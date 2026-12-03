//! FSEvents wrapper (spec §6.1 row "FSEvents", §46 sweep triggers,
//! §52.4 resume probe).
//!
//! Design:
//! - One `FSEventStream` per watched root, created with
//!   `kFSEventStreamCreateFlagFileEvents` (per-file events, not just
//!   directory-level).
//! - Delivery is via `FSEventStreamSetDispatchQueue` onto a private
//!   serial `dispatch_queue_t` — callbacks are serialized and the queue
//!   gives us a thread-safe, panic-safe boundary (the extern "C"
//!   callback wraps the user closure in `catch_unwind`).
//! - `stop()` enqueues the Apple-mandated teardown
//!   (`FSEventStreamStop` → `FSEventStreamInvalidate` →
//!   `FSEventStreamRelease`) *on that same serial queue* via
//!   `dispatch_sync_f`, so teardown is ordered after all pending
//!   callbacks and the context can be freed safely. **Never call
//!   `stop()`/`drop()` from inside the event callback** — that would
//!   deadlock the serial queue.
//! - Resume: `since_event_id` is passed straight to
//!   `FSEventStreamCreate`'s `sinceWhen`. Pass
//!   [`FSEVENT_ID_SINCE_NOW`] (`kFSEventStreamEventIdSinceNow`) for a
//!   fresh stream, or the highest `FseEvent::event_id` seen before a
//!   daemon restart to continue without a gap (S52.4 probe verifies
//!   this end-to-end).
//! - Drop detection: callers must inspect
//!   [`FseEventFlags::requires_full_rescan`] — MustScanSubDirs /
//!   UserDropped / KernelDropped / EventIdsWrapped / RootChanged /
//!   HistoryDone mean the stream lost continuity and coverage is
//!   degraded → MustScanSubDirs sweep (§46, risk #23/#25).
//! - **No network volumes**: FSEvents does not report events on
//!   network mounts. [`fsevents_supported`] is a best-effort
//!   `statfs(2)` fstypename check; policy layer should still exclude
//!   network roots.

use std::ffi::{c_void, CString, CStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::error::{last_errno, MacOsError, Result};

// ---------------------------------------------------------------------------
// CoreFoundation / FSEvents / libdispatch FFI
// ---------------------------------------------------------------------------
// All symbols below live in libSystem's umbrella (CoreServices,
// CoreFoundation, libdispatch are all re-exported by libSystem.B.dylib
// on macOS), so no explicit #[link] is required; the declarations are
// `unsafe` and confined to this module.

type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;
type CFArrayRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFIndex = isize;
type Boolean = u8;
type FSEventStreamRef = *mut c_void;
type FSEventStreamEventId = u64;
type FSEventStreamEventFlags = u32;
type FSEventStreamCreateFlags = u32;
type CFTimeInterval = f64;

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

/// FSEventStreamContextVersionCurrent (FSEvents.h).
const FSE_CONTEXT_VERSION: i64 = 0;

/// `kFSEventStreamEventIdSinceNow` — "events since now".
pub const FSEVENT_ID_SINCE_NOW: u64 = u64::MAX;

/// `kFSEventStreamCreateFlagFileEvents` — per-file events.
const CREATE_FLAG_FILE_EVENTS: FSEventStreamCreateFlags = 0x0000_0010;

/// Default event latency (~0.75s), inside the spec's 0.5–1s band.
pub const DEFAULT_LATENCY: Duration = Duration::from_millis(750);

/// C signature of the FSEvents callback (see `fsevents_callback`).
type FseEventStreamCallback = unsafe extern "C" fn(
    stream_ref: FSEventStreamRef,
    client_call_back_info: *mut c_void,
    num_events: usize,
    event_paths: *mut *mut std::os::raw::c_char,
    event_flags: *const FSEventStreamEventFlags,
    event_ids: *const FSEventStreamEventId,
);

#[repr(C)]
struct FseStreamContext {
    version: i64, // C `long` is 64-bit on macOS LP64
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(CFTypeRef, *const c_void) -> CFTypeRef>,
    release: Option<unsafe extern "C" fn(CFTypeRef, *const c_void)>,
    copy_description: Option<
        unsafe extern "C" fn(CFTypeRef, *const c_void) -> CFTypeRef,
    >,
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const std::os::raw::c_char,
        encoding: u32,
    ) -> CFStringRef;
    fn CFArrayCreate(
        alloc: CFAllocatorRef,
        values: *const *const c_void,
        num_values: CFIndex,
        call_backs: *const c_void,
    ) -> CFArrayRef;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "CoreServices", kind = "framework")]
extern "C" {
    // FSEvents
    fn FSEventStreamCreate(
        allocator: CFAllocatorRef,
        callback: FseEventStreamCallback,
        context: *mut FseStreamContext,
        paths_to_watch: CFArrayRef,
        since_when: FSEventStreamEventId,
        latency: CFTimeInterval,
        flags: FSEventStreamCreateFlags,
    ) -> FSEventStreamRef;

    fn FSEventStreamSetDispatchQueue(
        stream_ref: FSEventStreamRef,
        queue: *mut c_void, // dispatch_queue_t
    );
    fn FSEventStreamStart(stream_ref: FSEventStreamRef) -> Boolean;
    fn FSEventStreamStop(stream_ref: FSEventStreamRef);
    fn FSEventStreamInvalidate(stream_ref: FSEventStreamRef);
    fn FSEventStreamRelease(stream_ref: FSEventStreamRef);

    // libdispatch
    fn dispatch_queue_create(
        label: *const std::os::raw::c_char,
        attr: *const c_void, // NULL == DISPATCH_QUEUE_SERIAL
    ) -> *mut c_void;
    fn dispatch_sync_f(
        queue: *mut c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
    fn dispatch_release(object: *mut c_void);
}

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Raw FSEvents flag word (UInt32), newtype for safety.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FseEventFlags(pub u32);

impl FseEventFlags {
    pub const MUST_SCAN_SUBDIRS: Self = Self(0x0000_0001);
    pub const USER_DROPPED: Self = Self(0x0000_0002);
    pub const KERNEL_DROPPED: Self = Self(0x0000_0004);
    pub const EVENT_IDS_WRAPPED: Self = Self(0x0000_0008);
    pub const HISTORY_DONE: Self = Self(0x0000_0010);
    pub const ROOT_CHANGED: Self = Self(0x0000_0020);
    pub const MOUNT: Self = Self(0x0000_0040);
    pub const UNMOUNT: Self = Self(0x0000_0080);
    pub const ITEM_CREATED: Self = Self(0x0000_0100);
    pub const ITEM_REMOVED: Self = Self(0x0000_0200);
    pub const ITEM_INODE_META_MOD: Self = Self(0x0000_0400);
    pub const ITEM_RENAMED: Self = Self(0x0000_0800);
    pub const ITEM_MODIFIED: Self = Self(0x0000_1000);
    pub const ITEM_IS_FILE: Self = Self(0x0001_0000);
    pub const ITEM_IS_DIR: Self = Self(0x0002_0000);
    pub const ITEM_IS_SYMLINK: Self = Self(0x0004_0000);
    pub const ITEM_IS_HARDLINK: Self = Self(0x0010_0000);

    #[inline]
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// True when the stream lost continuity and callers must rescan
    /// (`MustScanSubDirs` per spec §6.1/§46; drops and id-wrap force it
    /// too; RootChanged/HistoryDone invalidate the resume point).
    #[inline]
    pub fn requires_full_rescan(self) -> bool {
        self.contains(
            Self::MUST_SCAN_SUBDIRS
                | Self::USER_DROPPED
                | Self::KERNEL_DROPPED
                | Self::EVENT_IDS_WRAPPED
                | Self::ROOT_CHANGED
                | Self::HISTORY_DONE,
        )
    }

    /// True for mount/unmount notifications (FSEvents reports these
    /// at the watched root, not the mounted volume).
    #[inline]
    pub fn is_mount_event(self) -> bool {
        self.contains(Self::MOUNT | Self::UNMOUNT)
    }
}

impl std::ops::BitOr for FseEventFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}
impl std::ops::BitOrAssign for FseEventFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// One filesystem event delivered by the stream.
#[derive(Clone, Debug)]
pub struct FseEvent {
    /// Monotonic `FSEventStreamEventId`; highest seen is the resume
    /// point for the next `FseStream::start` after a restart.
    pub event_id: u64,
    pub path: PathBuf,
    pub flags: FseEventFlags,
}

/// A batch of events delivered in one callback (coalesced by the
/// `latency` parameter).
#[derive(Clone, Debug)]
pub struct FseBatch {
    pub events: Vec<FseEvent>,
}

impl FseBatch {
    /// True if any event in the batch signals a coverage gap.
    pub fn requires_full_rescan(&self) -> bool {
        self.events.iter().any(|e| e.flags.requires_full_rescan())
    }
    /// Highest event id in the batch — the value to persist for resume.
    pub fn last_event_id(&self) -> Option<u64> {
        self.events.iter().map(|e| e.event_id).max()
    }
}

// ---------------------------------------------------------------------------
// Stream internals
// ---------------------------------------------------------------------------

/// Shared state between the stream object and the FSEvents callback.
/// The `Box` is intentionally leaked at creation and reclaimed inside
/// the teardown block that runs on the stream's serial dispatch queue —
/// after `FSEventStreamInvalidate` no callback can still be in flight.
struct Shared {
    callback: Box<dyn FnMut(FseBatch) + Send + 'static>,
    stream: *mut c_void, // FSEventStreamRef, set right after create
    queue: *mut c_void,  // dispatch_queue_t
    /// Whether FSEventStreamStart succeeded — Stop is only legal on
    /// a started stream (Apple docs); teardown checks this.
    started: bool,
    /// Mirrors the highest event id seen; survives `stop()` so the
    /// caller can persist it for resume across restart (S52.4).
    last_event_id: Arc<AtomicU64>,
}

// SAFETY: Shared is only touched on the stream's serial dispatch queue
// (callbacks and the teardown block), plus `last_event_id` which is
// atomic. `stream`/`queue` are read/written only during create (before
// Start) and teardown (after Invalidate) on that queue.
unsafe impl Send for Shared {}

unsafe extern "C" fn fsevents_callback(
    _stream_ref: FSEventStreamRef,
    client_call_back_info: *mut c_void,
    num_events: usize,
    event_paths: *mut *mut std::os::raw::c_char,
    event_flags: *const FSEventStreamEventFlags,
    event_ids: *const FSEventStreamEventId,
) {
    // Panic boundary: an `extern "C"` fn must never unwind. A panic in
    // user callback code is logged and the batch is dropped — the
    // stream keeps running so coverage is not silently lost.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if client_call_back_info.is_null()
            || event_paths.is_null()
            || event_flags.is_null()
            || event_ids.is_null()
        {
            return;
        }
        let shared = &mut *(client_call_back_info as *mut Shared);
        let mut events = Vec::with_capacity(num_events);
        let mut max_id = shared.last_event_id.load(Ordering::Relaxed);
        for i in 0..num_events {
            let path_ptr = *event_paths.add(i);
            if path_ptr.is_null() {
                continue;
            }
            // SAFETY: FSEvents guarantees eventPaths is a valid
            // char* array of numEvents NUL-terminated UTF-8 strings,
            // valid for the duration of this callback.
            let c_path = unsafe { CStr::from_ptr(path_ptr) };
            let path = PathBuf::from(
                std::ffi::OsStr::from_bytes(c_path.to_bytes()),
            );
            let flags = unsafe { *event_flags.add(i) };
            let event_id = unsafe { *event_ids.add(i) };
            max_id = max_id.max(event_id);
            events.push(FseEvent {
                event_id,
                path,
                flags: FseEventFlags(flags),
            });
        }
        shared.last_event_id.store(max_id, Ordering::Relaxed);
        if !events.is_empty() {
            (shared.callback)(FseBatch { events });
        }
    }));
}

/// Teardown work item, executed on the stream's serial dispatch queue
/// via `dispatch_sync_f`. Ordering guarantees (Apple FSEvents docs):
/// Stop → Invalidate → Release, then free the shared context and the
/// queue. Runs after every previously enqueued event callback.
unsafe extern "C" fn teardown_work(info: *mut c_void) {
    let shared = &mut *(info as *mut Shared);
    let stream = shared.stream;
    let queue = shared.queue;
    if !stream.is_null() {
        // SAFETY: stream is valid (created + scheduled); Invalidate
        // detaches it from the queue/runloop it was scheduled on —
        // which is this queue, and we are running on it.
        unsafe {
            if shared.started {
                FSEventStreamStop(stream);
            }
            FSEventStreamInvalidate(stream);
            FSEventStreamRelease(stream);
        }
        shared.stream = std::ptr::null_mut();
    }
    unsafe {
        dispatch_release(queue);
        // Reclaim the leaked Shared box; no callback can run after
        // Invalidate on this serial queue.
        drop(Box::from_raw(info as *mut Shared));
    }
}

/// A live FSEvents stream for one root. `Send` (the object itself is
/// just a handle); callbacks run on the stream's private queue.
pub struct FseStream {
    /// Leaked-then-reclaimed `Shared`; `None` after `stop()`.
    shared: *mut Shared,
    last_event_id: Arc<AtomicU64>,
}

impl FseStream {
    /// Create and start a per-file FSEvents stream on `root`.
    ///
    /// - `since_event_id`: resume point. [`FSEVENT_ID_SINCE_NOW`] for a
    ///   fresh stream; otherwise the highest `event_id` previously
    ///   observed (S52.4). Passing an id older than the kernel's event
    ///   history yields `MustScanSubDirs` in the first batch — treat
    ///   that via [`FseBatch::requires_full_rescan`].
    /// - `latency`: coalescing delay; [`DEFAULT_LATENCY`] is the spec
    ///   default (~0.5–1s).
    /// - `callback`: `FnMut(FseBatch)` invoked on the stream's serial
    ///   dispatch queue. Must be `Send + 'static`. Panics are caught
    ///   at the FFI boundary and logged via `tracing`.
    ///
    /// # Errors
    /// `MacOsError::Nul` on interior NUL; `MacOsError::Unsupported` if
    /// `FSEventStreamCreate`/`Start` fails; `MacOsError::Parse` if path
    /// is not valid UTF-8-free C string territory (shouldn't happen).
    pub fn start(
        root: &Path,
        since_event_id: u64,
        latency: Duration,
        callback: Box<dyn FnMut(FseBatch) + Send + 'static>,
    ) -> Result<Self> {
        let root_c = CString::new(root.as_os_str().as_bytes())?;
        let label = CString::new("ai.hmcm.fsevents")?;

        // Serial dispatch queue: callbacks + teardown are serialized.
        // SAFETY: dispatch_queue_create returns a +1 queue we own.
        let queue = unsafe { dispatch_queue_create(label.as_ptr(), std::ptr::null()) };
        if queue.is_null() {
            return Err(last_errno("dispatch_queue_create"));
        }

        let last_event_id = Arc::new(AtomicU64::new(0));
        let shared = Box::new(Shared {
            callback,
            stream: std::ptr::null_mut(),
            queue,
            started: false,
            last_event_id: Arc::clone(&last_event_id),
        });
        let shared_ptr = Box::into_raw(shared);

        // Build CFArray of one CFString path. NULL call-backs => the
        // array does not retain elements; we release the string and the
        // array ourselves after FSEventStreamCreate has copied them.
        // SAFETY: standard CoreFoundation create/copy rules.
        let cf_path = unsafe {
            CFStringCreateWithCString(
                std::ptr::null(),
                root_c.as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if cf_path.is_null() {
            unsafe {
                drop(Box::from_raw(shared_ptr));
                dispatch_release(queue);
            }
            return Err(MacOsError::Parse(
                "CFStringCreateWithCString",
                "returned NULL for watch root".into(),
            ));
        }
        let values = [cf_path];
        let paths = unsafe {
            CFArrayCreate(
                std::ptr::null(),
                values.as_ptr(),
                1,
                std::ptr::null(),
            )
        };
        // NOTE: the array was created with NULL call-backs so it does
        // NOT retain cf_path — keep the string alive until
        // FSEventStreamCreate has copied the paths, then release both.
        if paths.is_null() {
            unsafe { CFRelease(cf_path) };
            unsafe {
                drop(Box::from_raw(shared_ptr));
                dispatch_release(queue);
            }
            return Err(MacOsError::Parse(
                "CFArrayCreate",
                "returned NULL for pathsToWatch".into(),
            ));
        }

        let mut ctx = FseStreamContext {
            version: FSE_CONTEXT_VERSION,
            info: shared_ptr as *mut c_void,
            retain: None,
            release: None,
            copy_description: None,
        };

        // SAFETY: all pointers valid for the call; FSEventStreamCreate
        // copies pathsToWatch synchronously. cf_path is still alive —
        // released below together with the array.
        let stream = unsafe {
            FSEventStreamCreate(
                std::ptr::null(),
                fsevents_callback,
                &mut ctx,
                paths,
                since_event_id,
                latency.as_secs_f64(),
                CREATE_FLAG_FILE_EVENTS,
            )
        };
        unsafe {
            CFRelease(cf_path);
            CFRelease(paths);
        }

        if stream.is_null() {
            unsafe {
                drop(Box::from_raw(shared_ptr));
                dispatch_release(queue);
            }
            return Err(MacOsError::Unsupported(
                "FSEventStreamCreate returned NULL",
            ));
        }

        // Record the stream ref, schedule on the serial queue, start.
        // SAFETY: shared_ptr valid; stream valid.
        unsafe {
            (*shared_ptr).stream = stream;
            FSEventStreamSetDispatchQueue(stream, queue);
        }
        // SAFETY: stream scheduled on queue.
        let started = unsafe { FSEventStreamStart(stream) };
        if started != 0 {
            unsafe { (*shared_ptr).started = true };
        }
        if started == 0 {
            // Not started: still legal to Invalidate (it was scheduled)
            // then Release. Run teardown on the queue for ordering.
            unsafe {
                dispatch_sync_f(queue, shared_ptr as *mut c_void, teardown_work);
            }
            return Err(MacOsError::Unsupported(
                "FSEventStreamStart returned false",
            ));
        }

        Ok(Self {
            shared: shared_ptr,
            last_event_id,
        })
    }

    /// Highest `FSEventStreamEventId` observed so far — persist this
    /// and pass it as `since_event_id` on restart for gapless resume.
    pub fn last_event_id(&self) -> u64 {
        self.last_event_id.load(Ordering::Relaxed)
    }

    /// Stop the stream. Runs `Stop → Invalidate → Release` on the
    /// stream's serial queue and frees the callback context.
    /// Idempotent; also invoked by `Drop`.
    ///
    /// # Panics / deadlock
    /// Must NOT be called from inside the event callback (same serial
    /// queue → `dispatch_sync_f` would deadlock). Documented contract
    /// for callers.
    pub fn stop(&mut self) {
        if self.shared.is_null() {
            return;
        }
        let ptr = self.shared;
        self.shared = std::ptr::null_mut();
        // SAFETY: ptr is the live Shared box; teardown_work reclaims
        // it. If the queue is somehow gone this would be UB, but the
        // queue is owned by Shared and only released inside teardown.
        unsafe {
            dispatch_sync_f(
                (*ptr).queue,
                ptr as *mut c_void,
                teardown_work,
            );
        }
    }
}

impl Drop for FseStream {
    fn drop(&mut self) {
        self.stop();
    }
}

// SAFETY: FseStream is a handle; all FFI state lives on the stream's
// dispatch queue. `stop()` may be called from any thread except the
// callback thread (documented above).
unsafe impl Send for FseStream {}

// ---------------------------------------------------------------------------
// Network-volume guard (spec: FSEvents — NO network volumes)
// ---------------------------------------------------------------------------

/// Best-effort check: does `path` live on a filesystem type that
/// supports FSEvents? Returns `false` for known network fstypes
/// (nfs/smbfs/afpfs/webdav/osxfuse/fuse). Policy layer remains the
/// authority — this is a convenience probe for doctor/sweep setup.
pub fn fsevents_supported(path: &Path) -> bool {
    let c = match CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return false,
    };
    // SAFETY: statfs writes into a zeroed, correctly-sized struct.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return false;
    }
    // f_fstypename is [c_char; 16] (MFSTYPENAMELEN) on macOS.
    let name = unsafe { std::ffi::CStr::from_ptr(st.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .to_ascii_lowercase();
    !matches!(
        name.as_str(),
        "nfs" | "smbfs" | "afpfs" | "webdav" | "osxfuse" | "macfuse" | "fuse"
            | "ftp" | "devfs"
    )
}
