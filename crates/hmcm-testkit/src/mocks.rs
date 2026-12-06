//! Mock platform ops: VolumeOps, ProcOps, FsEventOps, NotifyOps, LaunchdOps
//! (bead gyn). All are PAL-trait impls over scripted in-memory state —
//! the same surface hmcm-macos implements for real.

use hmcm_core::error::HmcmError;
use hmcm_core::traits::{
    DeliveryStatus, FsEvent, FsEventOps, FsEventStream, LaunchdOps, LaunchdStatus, MountInfo,
    NotifyOps, ProcInfo, ProcOps, ProcPathRef, SharedEventStream, VolumeAttrs, VolumeOps,
};
use hmcm_core::volume::FsCaps;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// mockvol — scripted VolumeSample sources for forecast tests
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct MockVolumeOps {
    pub mounts_list: Vec<MountInfo>,
    pub attrs: HashMap<String, VolumeAttrs>,
    pub purgeable: HashMap<String, Option<u64>>,
    pub statfs_avail: u64,
}

impl MockVolumeOps {
    pub fn new() -> Self {
        MockVolumeOps {
            mounts_list: vec![MountInfo {
                path: PathBuf::from("/"),
                fstype: "apfs".into(),
                fsid: Some(1),
            }],
            attrs: HashMap::new(),
            purgeable: HashMap::new(),
            statfs_avail: 100 * 1024 * 1024 * 1024,
        }
    }
    pub fn with_mount(mut self, m: MountInfo) -> Self {
        self.mounts_list.push(m);
        self
    }
    pub fn with_attrs(mut self, mount: &str, a: VolumeAttrs) -> Self {
        self.attrs.insert(mount.to_string(), a);
        self
    }
    pub fn with_purgeable(mut self, mount: &str, bytes: Option<u64>) -> Self {
        self.purgeable.insert(mount.to_string(), bytes);
        self
    }
}

impl VolumeOps for MockVolumeOps {
    fn mounts(&self) -> Result<Vec<MountInfo>, HmcmError> {
        Ok(self.mounts_list.clone())
    }
    fn volume_attrs(&self, mount: &Path) -> Result<VolumeAttrs, HmcmError> {
        Ok(self
            .attrs
            .get(&mount.to_string_lossy().to_string())
            .cloned()
            .unwrap_or_else(|| VolumeAttrs {
                fstypename: "apfs".into(),
                capabilities: FsCaps::all(),
                ..Default::default()
            }))
    }
    fn purgeable_estimate(&self, mount: &Path) -> Result<Option<u64>, HmcmError> {
        Ok(self
            .purgeable
            .get(&mount.to_string_lossy().to_string())
            .copied()
            .flatten())
    }
}

/// Scripted avail_bytes series → VolumeSample replay for forecast tests.
#[derive(Clone, Debug)]
pub struct SampleScript {
    pub samples: VecDeque<hmcm_core::volume::VolumeSample>,
}

impl SampleScript {
    pub fn new(samples: Vec<hmcm_core::volume::VolumeSample>) -> Self {
        SampleScript {
            samples: samples.into(),
        }
    }
    pub fn next(&mut self) -> Option<hmcm_core::volume::VolumeSample> {
        self.samples.pop_front()
    }
    pub fn remaining(&self) -> usize {
        self.samples.len()
    }
}

// ---------------------------------------------------------------------------
// mockproc — ProcOps with controllable EPERM injection (coverage tests)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct MockProcOps {
    pub processes: Vec<ProcInfo>,
    /// pids that return PermissionDenied on proc_paths (EPERM injection)
    pub denied_pids: HashSet<u32>,
    /// pid → paths it "holds"
    pub path_refs: HashMap<u32, Vec<ProcPathRef>>,
    /// pid → region paths (expensive sweep simulation)
    pub region_refs: HashMap<u32, Vec<ProcPathRef>>,
    pub list_calls: Arc<Mutex<u32>>,
    /// (pid, path) pairs `region_backed_by` answered true for.
    pub region_backed: Vec<(u32, std::path::PathBuf)>,
    /// Number of `region_backed_by` calls (budget assertions read this).
    pub region_backed_calls: Arc<Mutex<u32>>,
}

impl MockProcOps {
    pub fn new() -> Self {
        MockProcOps::default()
    }
    pub fn with_process(mut self, p: ProcInfo) -> Self {
        self.processes.push(p);
        self
    }
    pub fn deny(mut self, pid: u32) -> Self {
        self.denied_pids.insert(pid);
        self
    }
    pub fn holds(mut self, pid: u32, paths: Vec<ProcPathRef>) -> Self {
        self.path_refs.insert(pid, paths);
        self
    }
    pub fn regions(mut self, pid: u32, paths: Vec<ProcPathRef>) -> Self {
        self.region_refs.insert(pid, paths);
        self
    }
    /// Script `region_backed_by(pid, path)` ⇒ true.
    pub fn region_backed(mut self, pid: u32, path: std::path::PathBuf) -> Self {
        self.region_backed.push((pid, path));
        self
    }
}

impl ProcOps for MockProcOps {
    fn list_processes(&self) -> Result<Vec<ProcInfo>, HmcmError> {
        *self.list_calls.lock().unwrap() += 1;
        Ok(self.processes.clone())
    }
    fn proc_paths(&self, pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
        if self.denied_pids.contains(&pid) {
            return Err(HmcmError::PermissionDenied(format!("pid {pid} denied")));
        }
        Ok(self.path_refs.get(&pid).cloned().unwrap_or_default())
    }
    fn region_paths(&self, pid: u32, budget: usize) -> Result<Vec<ProcPathRef>, HmcmError> {
        if self.denied_pids.contains(&pid) {
            return Err(HmcmError::PermissionDenied(format!("pid {pid} denied")));
        }
        Ok(self
            .region_refs
            .get(&pid)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .take(budget)
            .collect())
    }
    fn region_backed_by(&self, pid: u32, path: &std::path::Path) -> bool {
        *self.region_backed_calls.lock().unwrap() += 1;
        if self.denied_pids.contains(&pid) {
            // Denied ⇒ no evidence, same contract as the real impl.
            return false;
        }
        // True when the pair was scripted, or when a scripted region
        // ref for this pid sits at/under `path` (same containment rule
        // as the real kernel walk).
        self.region_backed
            .iter()
            .any(|(p, t)| *p == pid && t == path)
            || self.region_refs.get(&pid).is_some_and(|refs| {
                refs.iter()
                    .any(|r| r.path == path || r.path.starts_with(path))
            })
    }
    fn lsof_paths(&self, _pid: u32) -> Result<Vec<ProcPathRef>, HmcmError> {
        Ok(vec![])
    }
}

// ---------------------------------------------------------------------------
// mock events / notify / launchd
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct MockEventStream {
    pub last_id: AtomicU64,
    pub dropped_flag: std::sync::atomic::AtomicBool,
    pub stopped: std::sync::atomic::AtomicBool,
}

impl FsEventStream for MockEventStream {
    fn last_event_id(&self) -> u64 {
        self.last_id.load(Ordering::SeqCst)
    }
    fn dropped(&self) -> bool {
        self.dropped_flag.load(Ordering::SeqCst)
    }
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, Default)]
pub struct MockFsEventOps {
    /// streams created by watch(), in order
    pub streams: Arc<Mutex<Vec<Arc<MockEventStream>>>>,
    /// queued events delivered on next watch() call
    pub pending_events: Arc<Mutex<VecDeque<(PathBuf, u64, FsEvent)>>>,
}

impl MockFsEventOps {
    pub fn new() -> Self {
        Self::default()
    }
    /// Inject an event to be delivered to the NEXT watch() caller.
    pub fn inject(&self, root: &Path, flags: u64, paths: Vec<PathBuf>) {
        self.pending_events.lock().unwrap().push_back((
            root.to_path_buf(),
            0,
            FsEvent {
                root: root.to_path_buf(),
                paths,
                flags,
                event_id: 0,
                latency_secs: 0.0,
            },
        ));
    }
}

impl FsEventOps for MockFsEventOps {
    fn watch(
        &self,
        root: &Path,
        since_event_id: u64,
        mut cb: Box<dyn FnMut(FsEvent) + Send>,
    ) -> Result<SharedEventStream, HmcmError> {
        let stream = Arc::new(MockEventStream {
            last_id: AtomicU64::new(since_event_id),
            dropped_flag: std::sync::atomic::AtomicBool::new(false),
            stopped: std::sync::atomic::AtomicBool::new(false),
        });
        // drain pending events for this root
        let mut q = self.pending_events.lock().unwrap();
        let mut i = 0;
        while i < q.len() {
            if q[i].0 == root {
                let (_, _, mut ev) = q.remove(i).unwrap();
                ev.event_id = stream.last_id.fetch_add(1, Ordering::SeqCst) + 1;
                if ev.has_drop_flags() {
                    stream.dropped_flag.store(true, Ordering::SeqCst);
                }
                cb(ev);
            } else {
                i += 1;
            }
        }
        drop(q);
        self.streams.lock().unwrap().push(stream.clone());
        Ok(Box::new(ArcEventStream(stream)))
    }
}

struct ArcEventStream(Arc<MockEventStream>);
impl FsEventStream for ArcEventStream {
    fn last_event_id(&self) -> u64 {
        self.0.last_id.load(Ordering::SeqCst)
    }
    fn dropped(&self) -> bool {
        self.0.dropped_flag.load(Ordering::SeqCst)
    }
    fn stop(&self) {
        self.0.stop()
    }
}

#[derive(Clone, Debug)]
pub struct MockNotifyOps {
    pub log_entries: Arc<Mutex<Vec<(String, String, String)>>>,
    pub notify_calls: Arc<Mutex<Vec<(String, String)>>>,
    pub next_status: DeliveryStatus,
}

impl Default for MockNotifyOps {
    fn default() -> Self {
        MockNotifyOps {
            log_entries: Arc::new(Mutex::new(Vec::new())),
            notify_calls: Arc::new(Mutex::new(Vec::new())),
            next_status: DeliveryStatus::Delivered,
        }
    }
}

impl NotifyOps for MockNotifyOps {
    fn log(&self, category: &str, level: &str, msg: &str) {
        self.log_entries.lock().unwrap().push((
            category.to_string(),
            level.to_string(),
            msg.to_string(),
        ));
    }
    fn notify(&self, title: &str, body: &str) -> Result<DeliveryStatus, HmcmError> {
        self.notify_calls
            .lock()
            .unwrap()
            .push((title.to_string(), body.to_string()));
        Ok(self.next_status)
    }
}

#[derive(Clone, Debug)]
pub struct MockLaunchdOps {
    pub installed: Arc<Mutex<Vec<(PathBuf, Vec<String>)>>>,
    pub bootstraps: Arc<Mutex<Vec<PathBuf>>>,
    pub bootouts: Arc<Mutex<Vec<String>>>,
    pub status: LaunchdStatus,
}

impl Default for MockLaunchdOps {
    fn default() -> Self {
        MockLaunchdOps {
            installed: Arc::new(Mutex::new(Vec::new())),
            bootstraps: Arc::new(Mutex::new(Vec::new())),
            bootouts: Arc::new(Mutex::new(Vec::new())),
            status: LaunchdStatus {
                loaded: false,
                pid: None,
                last_exit_code: None,
                state: "not running".into(),
            },
        }
    }
}

impl LaunchdOps for MockLaunchdOps {
    fn install_plist(&self, plist_path: &Path, program_args: &[String]) -> Result<(), HmcmError> {
        self.installed
            .lock()
            .unwrap()
            .push((plist_path.to_path_buf(), program_args.to_vec()));
        Ok(())
    }
    fn bootstrap(&self, plist_path: &Path) -> Result<(), HmcmError> {
        self.bootstraps
            .lock()
            .unwrap()
            .push(plist_path.to_path_buf());
        Ok(())
    }
    fn bootout(&self, label: &str) -> Result<(), HmcmError> {
        self.bootouts.lock().unwrap().push(label.to_string());
        Ok(())
    }
    fn print_status(&self, _label: &str) -> Result<LaunchdStatus, HmcmError> {
        Ok(self.status.clone())
    }
}

// ---------------------------------------------------------------------------
// Pal bundle convenience
// ---------------------------------------------------------------------------

use hmcm_core::traits::Pal;

/// A fully-mocked PAL for tests.
pub struct MockPal {
    pub fs: crate::fakefs::FakeFs,
    pub vol: MockVolumeOps,
    pub proc: MockProcOps,
    pub events: MockFsEventOps,
    pub notify: MockNotifyOps,
    pub launchd: MockLaunchdOps,
}

impl MockPal {
    pub fn new() -> (Self, Pal) {
        let pal = MockPal {
            fs: crate::fakefs::FakeFs::new(),
            vol: MockVolumeOps::new(),
            proc: MockProcOps::new(),
            events: MockFsEventOps::new(),
            notify: MockNotifyOps::default(),
            launchd: MockLaunchdOps::default(),
        };
        let bundle = Pal::new(
            Arc::new(pal.fs.clone()),
            Arc::new(pal.vol.clone()),
            Arc::new(pal.proc.clone()),
            Arc::new(pal.events.clone()),
            Arc::new(pal.notify.clone()),
            Arc::new(pal.launchd.clone()),
        );
        (pal, bundle)
    }
}
