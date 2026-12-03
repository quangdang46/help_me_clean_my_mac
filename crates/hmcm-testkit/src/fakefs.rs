//! FakeFs — in-memory filesystem implementing `hmcm_core::FsOps`
//! (bead gyn). Supports:
//! - synthetic trees built via `insert_file/insert_dir/insert_symlink`
//! - hardlink webs (nlink>1, shared file_id) and SF_DATALESS injection
//! - mid-operation mutation via `mutate()` (the "injector" hook)
//! - failpoint injection (`fail_next`) for crash-path tests
//! - deep nesting beyond walker max_depth for boundary tests
//!
//! NOT a byte-exact APFS clone — semantics that matter to scan/exec logic
//! (lstat-no-follow, nlink, flags, sizes) are faithful; perf is irrelevant.

use hmcm_core::error::HmcmError;
use hmcm_core::traits::{BulkEntry, Fd, FsOps, OpenFlags, RenameFlags, SharedFd, UnlinkFlags};
use hmcm_core::types::{EntryKind, FsFlags, FsMeta};
use hmcm_core::volume::{FsCaps, VolumeId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Node model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FakeNode {
    pub kind: EntryKind,
    /// file payload bytes (files only)
    pub data: Vec<u8>,
    /// symlink target (symlinks only — stored RAW, never auto-resolved)
    pub link_target: Option<PathBuf>,
    /// logical_data_bytes override; defaults to data.len()
    pub logical_data_bytes: Option<u64>,
    pub allocated_bytes: u64,
    pub logical_allfork_bytes: Option<u64>,
    pub fs_flags: FsFlags,
    pub ext_flags: Option<u64>,
    pub clone_id: Option<u64>,
    pub clone_refcnt: Option<u32>,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub nlink: u32,
    pub volume_id: VolumeId,
    /// ATTR_CMNEXT_LINKID — shared across hardlinks of same inode
    pub file_id: u64,
}

impl FakeNode {
    fn file(path_ino: u64) -> Self {
        FakeNode {
            kind: EntryKind::File,
            data: Vec::new(),
            link_target: None,
            logical_data_bytes: None,
            allocated_bytes: 0,
            logical_allfork_bytes: None,
            fs_flags: FsFlags::empty(),
            ext_flags: None,
            clone_id: None,
            clone_refcnt: None,
            mtime_ns: 0,
            ctime_ns: 0,
            ino: path_ino,
            dev: 1,
            nlink: 1,
            volume_id: "fakevol".into(),
            file_id: path_ino,
        }
    }
    fn dir(ino: u64) -> Self {
        let mut n = Self::file(ino);
        n.kind = EntryKind::Dir;
        n.nlink = 2;
        n
    }
    fn symlink(ino: u64, target: PathBuf) -> Self {
        let mut n = Self::file(ino);
        n.kind = EntryKind::Symlink;
        n.link_target = Some(target);
        n.nlink = 1;
        n
    }
    fn logical_size(&self) -> u64 {
        self.logical_data_bytes.unwrap_or(self.data.len() as u64)
    }
    fn allfork_size(&self) -> u64 {
        self.logical_allfork_bytes
            .unwrap_or_else(|| self.logical_size())
    }
    fn to_meta(&self, name: OsString) -> FsMeta {
        FsMeta {
            name,
            kind: self.kind,
            logical_data_bytes: self.logical_size(),
            logical_allfork_bytes: self.allfork_size(),
            allocated_bytes: self.allocated_bytes.max(self.logical_size()),
            private_bytes_est: self
                .clone_refcnt
                .map(|c| self.logical_size() / c.max(1) as u64),
            fs_flags: self.fs_flags,
            ext_flags: self.ext_flags,
            clone_id: self.clone_id,
            clone_refcnt: self.clone_refcnt,
            dataless: self.fs_flags.contains(FsFlags::SF_DATALESS),
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            ino: self.ino,
            dev: self.dev,
            nlink: self.nlink,
            volume_id: self.volume_id.clone(),
            file_id: self.file_id,
        }
    }
    fn to_bulk(&self, name: OsString) -> BulkEntry {
        BulkEntry {
            name,
            kind_hint: self.kind,
            is_symlink: self.kind == EntryKind::Symlink,
            is_dir: self.kind == EntryKind::Dir,
            logical_data_bytes: self.logical_size(),
            allocated_bytes: self.allocated_bytes,
            fs_flags: self.fs_flags,
            ext_flags: self.ext_flags,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            ino: self.ino,
            dev: self.dev,
            nlink: self.nlink,
            file_id: self.file_id,
        }
    }
}

// ---------------------------------------------------------------------------
// FakeFs
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct FakeFsInner {
    /// canonical absolute path → node. Parent dirs are implicit unless
    /// explicitly inserted; `children_of` derives from path prefixes.
    pub nodes: BTreeMap<PathBuf, FakeNode>,
    /// fd table: id → (path, is_dir, writable)
    pub fds: BTreeMap<u64, FakeFdState>,
    pub next_fd: u64,
    pub next_ino: u64,
    /// failpoint: when set, next op of that class returns Err once
    pub fail_next: Option<FailPoint>,
    /// recorded calls for assertions
    pub calls: Vec<String>,
    pub caps_override: Option<FsCaps>,
    pub statfs_value: hmcm_core::traits::StatFs,
}

#[derive(Debug)]
pub struct FakeFdState {
    pub path: PathBuf,
    pub is_dir: bool,
    pub writable: bool,
    /// unlinked-but-open: path no longer resolves (delete-while-open)
    pub unlinked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailPoint {
    OpenDir,
    BulkEntries,
    Unlink,
    Rename,
    Stat,
    Write,
    Read,
    Any,
}

/// The fake filesystem. Cheap-clone handle (Arc<Mutex<inner>>).
#[derive(Clone)]
pub struct FakeFs {
    pub inner: Arc<Mutex<FakeFsInner>>,
}

impl Default for FakeFs {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeFs {
    pub fn new() -> Self {
        FakeFs {
            inner: Arc::new(Mutex::new(FakeFsInner {
                nodes: BTreeMap::new(),
                fds: BTreeMap::new(),
                next_fd: 1,
                next_ino: 1,
                fail_next: None,
                calls: Vec::new(),
                caps_override: None,
                statfs_value: hmcm_core::traits::StatFs {
                    f_bsize: 4096,
                    f_blocks: 1_000_000,
                    f_bfree: 500_000,
                    f_bavail: 400_000,
                    flags: 0,
                    fstypename: "apfs".into(),
                },
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeFsInner> {
        self.inner.lock().unwrap()
    }

    /// Allocate a fresh inode number.
    pub fn alloc_ino(&self) -> u64 {
        let mut g = self.lock();
        let i = g.next_ino;
        g.next_ino += 1;
        i
    }

    /// Build a fake Fd handle (used internally + by tests).
    pub fn make_fd(&self, path: PathBuf, is_dir: bool, writable: bool) -> SharedFd {
        let mut g = self.lock();
        let id = g.next_fd;
        g.next_fd += 1;
        g.fds.insert(
            id,
            FakeFdState {
                path: path.clone(),
                is_dir,
                writable,
                unlinked: false,
            },
        );
        Arc::new(FakeFdObj { id, path })
    }

    // ---- tree builders ----

    /// Insert (or overwrite) a file node. Creates implicit parent dirs.
    pub fn insert_file(&self, path: impl AsRef<Path>, data: &[u8]) -> u64 {
        self.insert_node(path, |ino| {
            let mut n = FakeNode::file(ino);
            n.data = data.to_vec();
            n.allocated_bytes = data.len() as u64;
            n.logical_allfork_bytes = Some(data.len() as u64);
            n
        })
    }

    /// Insert a file with explicit size but no payload (sparse/big-file sim).
    pub fn insert_sparse_file(&self, path: impl AsRef<Path>, size: u64, allocated: u64) -> u64 {
        self.insert_node(path, |ino| {
            let mut n = FakeNode::file(ino);
            n.logical_data_bytes = Some(size);
            n.allocated_bytes = allocated;
            n
        })
    }

    pub fn insert_dir(&self, path: impl AsRef<Path>) -> u64 {
        self.insert_node(path, FakeNode::dir)
    }

    pub fn insert_symlink(&self, path: impl AsRef<Path>, target: impl AsRef<Path>) -> u64 {
        let t = target.as_ref().to_path_buf();
        self.insert_node(path, |ino| FakeNode::symlink(ino, t))
    }

    /// Hardlink: new path pointing at SAME inode/file_id as `existing`.
    /// nlink on the shared identity is incremented.
    pub fn insert_hardlink(
        &self,
        existing: impl AsRef<Path>,
        link: impl AsRef<Path>,
    ) -> Result<u64, HmcmError> {
        let mut g = self.lock();
        let src = g
            .nodes
            .get(existing.as_ref())
            .cloned()
            .ok_or_else(|| HmcmError::NotFound(existing.as_ref().display().to_string()))?;
        if src.kind == EntryKind::Dir {
            return Err(HmcmError::InvalidInput("hardlink to dir".into()));
        }
        let mut n = src.clone();
        n.nlink = src.nlink.saturating_add(1);
        let ino = g.next_ino;
        g.next_ino += 1;
        // share identity: same file_id (linkid), new dir-entry ino
        n.ino = ino;
        let p = canonicalize_lexical(link.as_ref());
        g.nodes.insert(p.clone(), n);
        ensure_implicit_parents(&mut g, &p);
        Ok(ino)
    }

    /// Set arbitrary flags on a node (SF_DATALESS injection etc).
    pub fn set_flags(&self, path: impl AsRef<Path>, flags: FsFlags) {
        let mut g = self.lock();
        let p = canonicalize_lexical(path.as_ref());
        if let Some(n) = g.nodes.get_mut(&p) {
            n.fs_flags = flags;
        }
    }

    /// Arm a one-shot failpoint.
    pub fn fail_next(&self, fp: FailPoint) {
        self.lock().fail_next = Some(fp);
    }

    /// Arm caps override (default = all flags on).
    pub fn set_caps(&self, caps: FsCaps) {
        self.lock().caps_override = Some(caps);
    }

    /// Mutate the tree under lock — the mid-operation injection hook.
    pub fn mutate<R>(&self, f: impl FnOnce(&mut FakeFsInner) -> R) -> R {
        let mut g = self.lock();
        f(&mut g)
    }

    /// Read a call log entry count / contents for assertions.
    pub fn calls(&self) -> Vec<String> {
        self.lock().calls.clone()
    }

    fn check_fail(&self, g: &mut FakeFsInner, fp: FailPoint) -> Result<(), HmcmError> {
        if g.fail_next == Some(fp) || g.fail_next == Some(FailPoint::Any) {
            g.fail_next = None;
            g.calls.push(format!("FAILPOINT:{fp:?}"));
            return Err(HmcmError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("injected failpoint {fp:?}"),
            )));
        }
        Ok(())
    }

    fn insert_node(&self, path: impl AsRef<Path>, make: impl FnOnce(u64) -> FakeNode) -> u64 {
        let mut g = self.lock();
        let ino = g.next_ino;
        g.next_ino += 1;
        let mut n = make(ino);
        n.ino = ino;
        n.file_id = ino; // unique unless hardlinked
        let p = canonicalize_lexical(path.as_ref());
        g.nodes.insert(p.clone(), n);
        ensure_implicit_parents(&mut g, &p);
        ino
    }

    /// Resolve a path lexically (no symlink follow) → absolute normalized.
    fn resolve(&self, path: &Path) -> PathBuf {
        canonicalize_lexical(path)
    }

    /// Children of a dir path: immediate descendants (one level).
    fn children_of(g: &FakeFsInner, dir: &Path) -> Vec<(OsString, PathBuf)> {
        let mut out = Vec::new();
        for p in g.nodes.keys() {
            if let Ok(rel) = p.strip_prefix(dir) {
                if rel.components().count() == 1 {
                    if let Some(name) = rel.file_name() {
                        out.push((name.to_os_string(), p.clone()));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

fn canonicalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    out
}

fn ensure_implicit_parents(g: &mut FakeFsInner, path: &Path) {
    let mut cur = PathBuf::new();
    let comps: Vec<_> = path.components().collect();
    for c in &comps[..comps.len().saturating_sub(1)] {
        cur.push(c.as_os_str());
        if !g.nodes.contains_key(&cur) {
            let ino = g.next_ino;
            g.next_ino += 1;
            let mut n = FakeNode::dir(ino);
            n.ino = ino;
            n.file_id = ino;
            g.nodes.insert(cur.clone(), n);
        }
    }
    // root always exists
    if !g.nodes.contains_key(Path::new("/")) {
        let ino = g.next_ino;
        g.next_ino += 1;
        let mut n = FakeNode::dir(ino);
        n.ino = ino;
        n.file_id = ino;
        g.nodes.insert(PathBuf::from("/"), n);
    }
}

// ---------------------------------------------------------------------------
// Fd object
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct FakeFdObj {
    pub id: u64,
    pub path: PathBuf,
}

impl Fd for FakeFdObj {
    fn raw(&self) -> i32 {
        self.id as i32
    }
    fn path(&self) -> &Path {
        &self.path
    }
}

// ---------------------------------------------------------------------------
// FsOps impl
// ---------------------------------------------------------------------------

impl FsOps for FakeFs {
    fn open_dir_pinned(&self, canon: &Path) -> Result<SharedFd, HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::OpenDir)?;
        let p = canonicalize_lexical(canon);
        match g.nodes.get(&p) {
            Some(n) if n.kind == EntryKind::Dir => {
                g.calls.push(format!("open_dir_pinned:{}", p.display()));
                let id = g.next_fd;
                g.next_fd += 1;
                g.fds.insert(
                    id,
                    FakeFdState {
                        path: p.clone(),
                        is_dir: true,
                        writable: false,
                        unlinked: false,
                    },
                );
                Ok(Arc::new(FakeFdObj { id, path: p }))
            }
            Some(_) => Err(HmcmError::InvalidInput(format!(
                "not a dir: {}",
                p.display()
            ))),
            None => Err(HmcmError::NotFound(p.display().to_string())),
        }
    }

    fn open_dir_at(&self, dir: &dyn Fd, name: &OsStr) -> Result<SharedFd, HmcmError> {
        let p = dir.path().join(name);
        self.open_dir_pinned(&p)
    }

    fn open_file_at(
        &self,
        dir: Option<&dyn Fd>,
        path: &Path,
        flags: OpenFlags,
    ) -> Result<SharedFd, HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::OpenDir)?;
        let p = match dir {
            Some(d) if path.is_relative() => canonicalize_lexical(&d.path().join(path)),
            _ => canonicalize_lexical(path),
        };
        // nofollow_any: any symlink component → ELOOP-ish error
        if flags.nofollow_any {
            let mut cur = PathBuf::new();
            for c in p.components() {
                cur.push(c.as_os_str());
                if let Some(n) = g.nodes.get(&cur) {
                    if n.kind == EntryKind::Symlink {
                        return Err(HmcmError::InvalidInput(format!("ELOOP: {}", cur.display())));
                    }
                }
            }
        }
        // resolve symlink components when allowed (lexical, bounded 40 hops)
        let mut resolved = p.clone();
        if !flags.nofollow_any {
            for _ in 0..40 {
                let mut cur = PathBuf::new();
                let mut hit: Option<PathBuf> = None;
                for c in resolved.components() {
                    cur.push(c.as_os_str());
                    if let Some(n) = g.nodes.get(&cur) {
                        if n.kind == EntryKind::Symlink {
                            if let Some(t) = &n.link_target {
                                hit = Some(t.clone());
                                break;
                            }
                        }
                    }
                }
                match hit {
                    Some(t) => {
                        // rebuild: prefix-before-symlink + target + suffix
                        let mut np = PathBuf::new();
                        let mut seen = false;
                        for c in resolved.components() {
                            np.push(c.as_os_str());
                            if np == cur
                                && g.nodes.get(&np).map(|n| n.kind) == Some(EntryKind::Symlink)
                            {
                                np.pop();
                                if t.is_absolute() {
                                    np = PathBuf::new();
                                }
                                np.push(&t);
                                seen = true;
                            }
                        }
                        resolved = canonicalize_lexical(&np);
                    }
                    None => break,
                }
            }
        }
        let p = resolved;
        let node_kind = g.nodes.get(&p).map(|n| (n.kind, n.kind == EntryKind::Dir));
        match node_kind {
            Some((kind, is_dir)) => {
                if flags.directory && kind != EntryKind::Dir {
                    return Err(HmcmError::InvalidInput("ENOTDIR".into()));
                }
                if flags.write && flags.create && !g.nodes.contains_key(&p) {
                    let ino = g.next_ino;
                    g.next_ino += 1;
                    let mut node = FakeNode::file(ino);
                    node.ino = ino;
                    node.file_id = ino;
                    g.nodes.insert(p.clone(), node);
                    ensure_implicit_parents(&mut g, &p);
                }
                let id = g.next_fd;
                g.next_fd += 1;
                g.fds.insert(
                    id,
                    FakeFdState {
                        path: p.clone(),
                        is_dir,
                        writable: flags.write,
                        unlinked: false,
                    },
                );
                g.calls.push(format!("open_file_at:{}", p.display()));
                Ok(Arc::new(FakeFdObj { id, path: p }))
            }
            None => {
                if flags.create && flags.write {
                    let ino = g.next_ino;
                    g.next_ino += 1;
                    let mut node = FakeNode::file(ino);
                    node.ino = ino;
                    node.file_id = ino;
                    g.nodes.insert(p.clone(), node);
                    ensure_implicit_parents(&mut g, &p);
                    let id = g.next_fd;
                    g.next_fd += 1;
                    g.fds.insert(
                        id,
                        FakeFdState {
                            path: p.clone(),
                            is_dir: false,
                            writable: true,
                            unlinked: false,
                        },
                    );
                    return Ok(Arc::new(FakeFdObj { id, path: p }));
                }
                Err(HmcmError::NotFound(p.display().to_string()))
            }
        }
    }

    fn bulk_entries(&self, dir: &dyn Fd, max: usize) -> Result<Vec<BulkEntry>, HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::BulkEntries)?;
        let dir_path = dir.path().to_path_buf();
        let children = Self::children_of(&g, &dir_path);
        let mut out = Vec::new();
        for (name, p) in children.into_iter().take(max) {
            if let Some(n) = g.nodes.get(&p) {
                out.push(n.to_bulk(name));
            }
        }
        g.calls.push(format!(
            "bulk_entries:{}({})",
            dir_path.display(),
            out.len()
        ));
        Ok(out)
    }

    fn stat_at(&self, dir: Option<&dyn Fd>, name: &OsStr) -> Result<Option<FsMeta>, HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::Stat)?;
        let p = match dir {
            Some(d) => canonicalize_lexical(&d.path().join(name)),
            None => canonicalize_lexical(Path::new(name)),
        };
        Ok(g.nodes.get(&p).map(|n| n.to_meta(name.to_os_string())))
    }

    fn stat_path(&self, path: &Path) -> Result<Option<FsMeta>, HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::Stat)?;
        let p = canonicalize_lexical(path);
        let name = p.file_name().map(|s| s.to_os_string()).unwrap_or_default();
        Ok(g.nodes.get(&p).map(|n| n.to_meta(name)))
    }

    fn unlink_at(&self, dir: &dyn Fd, name: &OsStr, flags: UnlinkFlags) -> Result<(), HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::Unlink)?;
        let p = canonicalize_lexical(&dir.path().join(name));
        let Some(n) = g.nodes.get(&p).cloned() else {
            return Err(HmcmError::NotFound(p.display().to_string()));
        };
        if n.kind == EntryKind::Dir {
            if !flags.removedir {
                return Err(HmcmError::InvalidInput("EISDIR".into()));
            }
            // ENOTEMPTY if children exist
            if Self::children_of(&g, &p).is_empty() == false {
                return Err(HmcmError::InvalidInput("ENOTEMPTY".into()));
            }
        }
        g.nodes.remove(&p);
        // mark open fds unlinked
        for fd in g.fds.values_mut() {
            if fd.path == p {
                fd.unlinked = true;
            }
        }
        g.calls.push(format!("unlink_at:{}", p.display()));
        Ok(())
    }

    fn rename_atx(
        &self,
        src_dir: &dyn Fd,
        src_name: &OsStr,
        dst_dir: &dyn Fd,
        dst_name: &OsStr,
        flags: RenameFlags,
    ) -> Result<(), HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::Rename)?;
        let src = canonicalize_lexical(&src_dir.path().join(src_name));
        let dst = canonicalize_lexical(&dst_dir.path().join(dst_name));
        if !g.nodes.contains_key(&src) {
            return Err(HmcmError::NotFound(src.display().to_string()));
        }
        if flags.excl && g.nodes.contains_key(&dst) {
            return Err(HmcmError::InvalidInput(format!(
                "EEXIST: {}",
                dst.display()
            )));
        }
        let node = g.nodes.remove(&src).unwrap();
        g.nodes.insert(dst.clone(), node);
        // retarget open fds
        for fd in g.fds.values_mut() {
            if fd.path == src {
                fd.path = dst.clone();
            }
        }
        g.calls
            .push(format!("rename_atx:{}->{}", src.display(), dst.display()));
        Ok(())
    }

    fn fullfsync_file(&self, _file: &dyn Fd) -> Result<(), HmcmError> {
        Ok(())
    }
    fn fullfsync_dir(&self, _dir: &dyn Fd) -> Result<(), HmcmError> {
        Ok(())
    }

    fn write_at(&self, file: &dyn Fd, buf: &[u8]) -> Result<usize, HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::Write)?;
        // resolve via fd table to honor unlinked fds
        let fd_id = file.raw() as u64;
        let path = g
            .fds
            .get(&fd_id)
            .map(|f| f.path.clone())
            .unwrap_or_else(|| file.path().to_path_buf());
        let Some(n) = g.nodes.get_mut(&path) else {
            return Err(HmcmError::NotFound(path.display().to_string()));
        };
        n.data.extend_from_slice(buf);
        n.allocated_bytes = n.data.len() as u64;
        n.logical_data_bytes = Some(n.data.len() as u64);
        Ok(buf.len())
    }

    fn read_at(&self, file: &dyn Fd, buf: &mut [u8]) -> Result<usize, HmcmError> {
        let mut g = self.lock();
        self.check_fail(&mut g, FailPoint::Read)?;
        let fd_id = file.raw() as u64;
        let path = g
            .fds
            .get(&fd_id)
            .map(|f| f.path.clone())
            .unwrap_or_else(|| file.path().to_path_buf());
        let Some(n) = g.nodes.get(&path) else {
            return Err(HmcmError::NotFound(path.display().to_string()));
        };
        let n_read = buf.len().min(n.data.len());
        buf[..n_read].copy_from_slice(&n.data[..n_read]);
        Ok(n_read)
    }

    fn canonicalize(&self, path: &Path) -> Result<PathBuf, HmcmError> {
        // lexical canonicalize + resolve final symlink if present
        let p = canonicalize_lexical(path);
        let g = self.lock();
        if let Some(n) = g.nodes.get(&p) {
            if n.kind == EntryKind::Symlink {
                if let Some(t) = &n.link_target {
                    return Ok(canonicalize_lexical(
                        &p.parent().unwrap_or(Path::new("/")).join(t),
                    ));
                }
            }
        }
        Ok(p)
    }

    fn statfs(&self, _path: &Path) -> Result<hmcm_core::traits::StatFs, HmcmError> {
        Ok(self.lock().statfs_value.clone())
    }

    fn exists_lstat(&self, path: &Path) -> Result<bool, HmcmError> {
        let g = self.lock();
        Ok(g.nodes.contains_key(&canonicalize_lexical(path)))
    }

    fn caps(&self) -> FsCaps {
        self.lock().caps_override.unwrap_or_else(FsCaps::all)
    }

    fn probe_caps(&self) -> Result<FsCaps, HmcmError> {
        Ok(self.caps())
    }
}
