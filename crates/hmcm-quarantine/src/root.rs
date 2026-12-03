//! QuarantineRootResolver (bead o52; spec §8.2 v2.1 redesign, §52.2 P0.3/P0.6).
//!
//! NEVER `<mount>/.hmcm-quarantine/` — mount roots are typically not
//! user-writable. Candidates, in preference order:
//! 1. `{volume}/Users/*/Library/Application Support/hmcm/quarantine`
//!    (boot Data volume common case; firmlinks resolve to the same APFS
//!    container as user caches → same-volume rename holds).
//! 2. `{volume}/Users/Shared/hmcm-quarantine` — world-writable BUT sticky;
//!    the sticky bit is VERIFIED, never assumed.
//! `~/.Trash`-adjacent dirs are NEVER used (Finder-owned).
//!
//! EVERY candidate must pass ALL checks:
//! - `statfs`/volume-attrs VolumeKey == target volume (E1.3)
//! - `access(W_OK)` as euid
//! - owner == euid AND mode EXACTLY 0700 (group-writable REJECTED — P0.6)
//! - not a symlink
//! - parent owned by euid-or-root AND not group/world-writable-without-sticky
//! - rename PROBE succeeds (create+rename+delete `.probe` via pinned dirfd)
//!
//! The resolved root is cached per VolumeKey but RE-VERIFIED on every
//! quarantine transaction (a volume can be remounted between calls).
//! No valid root → [`QError::RootUnavailable`] → preserve + report.
//! There is NO data-root fallback copy in v2.

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_core::quarantine::QuarantineRoot;
use hmcm_core::traits::{FsOps, OpenFlags, RenameFlags, SharedFd, UnlinkFlags, VolumeOps};
use hmcm_core::volume::VolumeKey;

use crate::QError;

/// Probe-file basename used by the operational rename check.
const PROBE_PREFIX: &str = ".hmcm-qprobe-";

/// Why a candidate was rejected (diagnostics; never fatal by itself).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectReason {
    Missing,
    IsSymlink,
    NotDir,
    WrongOwner(u32),
    WrongMode(u32),
    NotWritable,
    WrongVolume(String),
    ParentUnsafe(String),
    ProbeFailed(String),
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RejectReason::Missing => write!(f, "missing"),
            RejectReason::IsSymlink => write!(f, "is symlink"),
            RejectReason::NotDir => write!(f, "not a directory"),
            RejectReason::WrongOwner(u) => write!(f, "owner {u} != euid"),
            RejectReason::WrongMode(m) => write!(f, "mode {m:o} != 0700"),
            RejectReason::NotWritable => write!(f, "access(W_OK) denied"),
            RejectReason::WrongVolume(v) => write!(f, "volume mismatch: {v}"),
            RejectReason::ParentUnsafe(p) => write!(f, "parent unsafe: {p}"),
            RejectReason::ProbeFailed(p) => write!(f, "rename probe failed: {p}"),
        }
    }
}

/// Parent-dir safety rule (spec §8.2): owner ∈ {euid, root} AND
/// NOT (group- or world-writable AND not sticky). Sticky (S_ISVTX)
/// neutralizes the symlink-plant risk in shared dirs like /Users/Shared.
pub fn parent_mode_ok(owner: u32, mode: u32, euid: u32) -> bool {
    if owner != euid && owner != 0 {
        return false;
    }
    let perm = mode & 0o7777;
    let group_or_world_writable = perm & 0o022 != 0;
    let sticky = perm & 0o1000 != 0;
    !(group_or_world_writable && !sticky)
}

/// Order raw candidate paths: all `*/Library/Application Support/...`
/// candidates first (sorted for determinism), then `Users/Shared/...`.
/// Pure function — unit-tested.
pub fn order_candidates(candidates: Vec<PathBuf>) -> Vec<PathBuf> {
    let is_shared = |p: &Path| {
        p.components()
            .any(|c| matches!(c, std::path::Component::Normal(s) if s == "Shared"))
            && p.ends_with("hmcm-quarantine")
    };
    let mut primary: Vec<PathBuf> = candidates
        .iter()
        .filter(|p| !is_shared(p))
        .cloned()
        .collect();
    let mut shared: Vec<PathBuf> = candidates.into_iter().filter(|p| is_shared(p)).collect();
    primary.sort();
    shared.sort();
    primary.extend(shared);
    primary
}

/// Per-volume quarantine root resolver.
pub struct QuarantineRootResolver {
    fs: Arc<dyn FsOps>,
    vol: Arc<dyn VolumeOps>,
    clock: Arc<dyn Clock>,
    /// cache of last-verified root per VolumeKey — ALWAYS re-verified
    /// before use (resolve() re-runs verify_candidate on the cached path).
    cache: Mutex<HashMap<VolumeKey, QuarantineRoot>>,
}

impl QuarantineRootResolver {
    pub fn new(fs: Arc<dyn FsOps>, vol: Arc<dyn VolumeOps>, clock: Arc<dyn Clock>) -> Self {
        QuarantineRootResolver {
            fs,
            vol,
            clock,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Resolve a safe quarantine root for `volume`. Uses the cached path
    /// when present but re-verifies it fully; falls back to scanning
    /// candidates. Returns [`QError::RootUnavailable`] when nothing
    /// verifies — caller preserves + reports.
    ///
    /// `mount_hint` optionally pins the mount point to search (e.g. from
    /// VolumeSample); when None the mount table is consulted.
    pub fn resolve(
        &self,
        volume: &VolumeKey,
        mount_hint: Option<&Path>,
    ) -> Result<QuarantineRoot, QError> {
        // 1. cached candidate — re-verify fully (spec: re-verify EVERY txn)
        if let Some(cached) = self.cache.lock().unwrap().get(volume).cloned() {
            match self.verify_candidate(&cached.path, volume) {
                Ok(root) => return Ok(root),
                Err(_) => {
                    self.cache.lock().unwrap().remove(volume);
                }
            }
        }
        // 2. discover candidates on the volume's mount point
        let mount = self.mount_for(volume, mount_hint)?;
        let candidates = self.discover_candidates(&mount);
        let mut rejects = Vec::new();
        for cand in order_candidates(candidates) {
            match self.verify_candidate(&cand, volume) {
                Ok(root) => {
                    self.cache
                        .lock()
                        .unwrap()
                        .insert(volume.clone(), root.clone());
                    return Ok(root);
                }
                Err(r) => rejects.push(format!("{}: {r}", cand.display())),
            }
        }
        Err(QError::RootUnavailable(
            volume.clone(),
            if rejects.is_empty() {
                "no candidate paths exist".into()
            } else {
                rejects.join("; ")
            },
        ))
    }

    /// Re-verify an already-resolved root (called at the top of EVERY
    /// quarantine transaction — the cache stores capability, not trust).
    pub fn reverify(&self, root: &QuarantineRoot) -> Result<QuarantineRoot, QError> {
        self.verify_candidate(&root.path, &root.volume)
            .map_err(|r| {
                QError::RootUnavailable(
                    root.volume.clone(),
                    format!("reverify {}: {r}", root.path.display()),
                )
            })
    }

    /// Find the mount point for `volume`: explicit hint → mounts() match
    /// by volume_attrs uuid → mount_point_display fallback.
    fn mount_for(&self, volume: &VolumeKey, mount_hint: Option<&Path>) -> Result<PathBuf, QError> {
        if let Some(h) = mount_hint {
            return Ok(h.to_path_buf());
        }
        if let Some(mp) = &volume.mount_point_display {
            return Ok(mp.clone());
        }
        let mounts = self
            .vol
            .mounts()
            .map_err(|e| QError::RootUnavailable(volume.clone(), format!("mounts: {e}")))?;
        for m in mounts {
            // match by uuid when available
            if let Ok(attrs) = self.vol.volume_attrs(&m.path) {
                let uuid_match = match (&volume.mount_uuid, &attrs.uuid) {
                    (Some(want), Some(got)) => want == got,
                    _ => false,
                };
                let type_match = volume.fstypename.is_empty()
                    || attrs.fstypename.is_empty()
                    || attrs.fstypename == volume.fstypename
                    || m.fstype == volume.fstypename;
                if uuid_match && type_match {
                    return Ok(m.path);
                }
            }
        }
        Err(QError::RootUnavailable(
            volume.clone(),
            "no mount point found for volume".into(),
        ))
    }

    /// Enumerate candidate quarantine dirs under `mount`.
    /// `/Users/*` entries: regular user homes get
    /// `Library/Application Support/hmcm/quarantine`; `Shared` gets
    /// `hmcm-quarantine` directly (world-writable+sticky).
    fn discover_candidates(&self, mount: &Path) -> Vec<PathBuf> {
        let users = mount.join("Users");
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(&users) else {
            return out;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            let p = e.path();
            // skip symlinked user dirs — never follow (parent checks
            // would be meaningless through a link)
            if p.symlink_metadata()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            if name == "Shared" {
                out.push(p.join("hmcm-quarantine"));
            } else {
                out.push(
                    p.join("Library")
                        .join("Application Support")
                        .join("hmcm")
                        .join("quarantine"),
                );
            }
        }
        out
    }

    /// FULL verification of one candidate path. Returns the
    /// [`QuarantineRoot`] on success or the first [`RejectReason`].
    pub fn verify_candidate(
        &self,
        path: &Path,
        volume: &VolumeKey,
    ) -> Result<QuarantineRoot, RejectReason> {
        // -- existence / type / symlink (lstat semantics) --
        let md = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => return Err(RejectReason::Missing),
        };
        if md.file_type().is_symlink() {
            return Err(RejectReason::IsSymlink);
        }
        if !md.is_dir() {
            return Err(RejectReason::NotDir);
        }

        // -- owner == euid AND mode EXACTLY 0700 (P0.6) --
        let euid = unsafe { libc::geteuid() } as u32;
        if md.uid() != euid {
            return Err(RejectReason::WrongOwner(md.uid()));
        }
        let mode = md.mode() & 0o7777;
        if mode != 0o700 {
            return Err(RejectReason::WrongMode(mode));
        }

        // -- access(W_OK) as euid --
        let c_path = match std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
            Ok(c) => c,
            Err(_) => return Err(RejectReason::Missing),
        };
        // SAFETY: c_path NUL-terminated; access(2) is read-only probe.
        if unsafe { libc::access(c_path.as_ptr(), libc::W_OK) } != 0 {
            return Err(RejectReason::NotWritable);
        }

        // -- volume identity: ATTR_VOL_* uuid+fstypename must match target --
        match self.vol_attrs_match(path, volume) {
            Ok(true) => {}
            Ok(false) => {
                return Err(RejectReason::WrongVolume(format!(
                    "candidate volume != {:?}",
                    volume
                )))
            }
            Err(e) => return Err(RejectReason::WrongVolume(format!("attrs: {e}"))),
        }

        // -- parent owned by euid-or-root, not gw/world-writable w/o sticky --
        let parent = path.parent().ok_or(RejectReason::Missing)?;
        match self.verify_parent(parent, euid) {
            Ok(()) => {}
            Err(r) => return Err(r),
        }

        // -- operational rename probe via pinned parent dirfd --
        match self.probe_rename(parent) {
            Ok(()) => {}
            Err(e) => return Err(RejectReason::ProbeFailed(e)),
        }

        Ok(QuarantineRoot {
            volume: volume.clone(),
            path: path.to_path_buf(),
            verified_owner_uid: euid,
            verified_mode: 0o700,
            verified_at: self.clock.wall(),
        })
    }

    /// VolumeKey equality check via `VolumeOps::volume_attrs`
    /// (ATTR_VOL_UUID + fstypename). Falls back to fstypename+mount-point
    /// display comparison when uuid is unavailable on either side.
    fn vol_attrs_match(&self, path: &Path, volume: &VolumeKey) -> Result<bool, HmcmError> {
        let attrs = self.vol.volume_attrs(path)?;
        match (&volume.mount_uuid, &attrs.uuid) {
            (Some(want), Some(got)) => {
                if want != got {
                    return Ok(false);
                }
            }
            _ => {
                // uuid unavailable — require fstypename match AND the
                // candidate living under the target's mount point.
                if !volume.fstypename.is_empty()
                    && !attrs.fstypename.is_empty()
                    && attrs.fstypename != volume.fstypename
                {
                    return Ok(false);
                }
                if let Some(mp) = &volume.mount_point_display {
                    if !path.starts_with(mp) {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    /// Parent safety: exists, is a real dir (not symlink), owner ∈
    /// {euid, root}, and `parent_mode_ok`.
    fn verify_parent(&self, parent: &Path, euid: u32) -> Result<(), RejectReason> {
        let md = match std::fs::symlink_metadata(parent) {
            Ok(m) => m,
            Err(_) => return Err(RejectReason::ParentUnsafe("parent missing".into())),
        };
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(RejectReason::ParentUnsafe("parent not a real dir".into()));
        }
        if !parent_mode_ok(md.uid(), md.mode(), euid) {
            return Err(RejectReason::ParentUnsafe(format!(
                "uid={} mode={:o}",
                md.uid(),
                md.mode() & 0o7777
            )));
        }
        Ok(())
    }

    /// Operational probe: create `.hmcm-qprobe-*` file inside `parent`
    /// via pinned dirfd, rename it, delete it — proving rename actually
    /// works (capability flags alone are not trusted, E4.8 philosophy).
    fn probe_rename(&self, parent: &Path) -> Result<(), String> {
        let canon = self
            .fs
            .canonicalize(parent)
            .map_err(|e| format!("canonicalize: {e}"))?;
        let dirfd: SharedFd = self
            .fs
            .open_dir_pinned(&canon)
            .map_err(|e| format!("open_dir_pinned: {e}"))?;

        let pid = std::process::id();
        let n = self.probe_counter_next();
        let name = OsString::from(format!("{PROBE_PREFIX}{pid}-{n}"));
        let name2 = OsString::from(format!("{PROBE_PREFIX}{pid}-{n}.moved"));

        let flags = OpenFlags {
            read: false,
            write: true,
            create: true,
            truncate: true,
            append: false,
            nofollow_any: true,
            resolve_beneath: false,
            directory: false,
            cloexec: true,
        };
        let file = self
            .fs
            .open_file_at(Some(dirfd.as_ref()), Path::new(&name), flags)
            .map_err(|e| format!("probe create: {e}"))?;
        self.fs
            .write_at(file.as_ref(), b"probe")
            .map_err(|e| format!("probe write: {e}"))?;
        self.fs
            .fullfsync_file(file.as_ref())
            .map_err(|e| format!("probe fsync: {e}"))?;
        drop(file);

        // rename probe→moved via the ONLY permitted atomic no-replace op
        self.fs
            .rename_atx(
                dirfd.as_ref(),
                &name,
                dirfd.as_ref(),
                &name2,
                RenameFlags::NO_REPLACE_ANY,
            )
            .map_err(|e| format!("probe rename: {e}"))?;

        // cleanup both names (one should exist)
        let _ = self.fs.unlink_at(
            dirfd.as_ref(),
            &name2,
            UnlinkFlags {
                removedir: false,
                nofollow_any: true,
            },
        );
        let _ = self.fs.unlink_at(
            dirfd.as_ref(),
            &name,
            UnlinkFlags {
                removedir: false,
                nofollow_any: true,
            },
        );
        let _ = self.fs.fullfsync_dir(dirfd.as_ref());
        Ok(())
    }
}

// Probe counter is thread-local (resolver may be shared; uniqueness only
// needs to avoid colliding with a leftover probe file in the same dir).
use std::sync::atomic::AtomicU64;
thread_local! {
    static PROBE_N: AtomicU64 = AtomicU64::new(0);
}

impl QuarantineRootResolver {
    fn probe_counter_next(&self) -> u64 {
        PROBE_N.with(|c| c.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_mode_rules() {
        let euid = 501;
        // owner==euid, 0700 → ok
        assert!(parent_mode_ok(501, 0o40700, euid));
        // owner==root, 0755 → ok (root-owned, not group/world-writable)
        assert!(parent_mode_ok(0, 0o40755, euid));
        // root-owned 1777 sticky (e.g. /Users/Shared) → ok
        assert!(parent_mode_ok(0, 0o41777, euid));
        // root-owned 0777 NO sticky → reject
        assert!(!parent_mode_ok(0, 0o40777, euid));
        // euid-owned 0775 group-writable no sticky → reject
        assert!(!parent_mode_ok(501, 0o40775, euid));
        // euid-owned 1777 sticky → ok
        assert!(parent_mode_ok(501, 0o41777, euid));
        // foreign owner → reject even if safe perms
        assert!(!parent_mode_ok(999, 0o40700, euid));
    }

    #[test]
    fn candidate_ordering() {
        let cands = vec![
            PathBuf::from("/v/Users/Shared/hmcm-quarantine"),
            PathBuf::from("/v/Users/bob/Library/Application Support/hmcm/quarantine"),
            PathBuf::from("/v/Users/alice/Library/Application Support/hmcm/quarantine"),
        ];
        let ordered = order_candidates(cands);
        assert_eq!(
            ordered[0],
            PathBuf::from("/v/Users/alice/Library/Application Support/hmcm/quarantine")
        );
        assert_eq!(
            ordered[1],
            PathBuf::from("/v/Users/bob/Library/Application Support/hmcm/quarantine")
        );
        assert_eq!(ordered[2], PathBuf::from("/v/Users/Shared/hmcm-quarantine"));
    }
}
