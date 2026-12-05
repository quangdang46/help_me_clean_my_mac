//! Volume sampling — `getmntinfo` + `statfs` + `getattrlist(ATTR_VOL_*)`
//! (spec §6.1 capability rows, §7.1 VolumeSample inputs, §23.1).
//!
//! # What this module provides
//!
//! - [`list_mounts`] — raw mount table via `getmntinfo(3)` (`MNT_NOWAIT`).
//! - [`volume_attrs`] — per-path volume attributes via `getattrlist` with
//!   `ATTR_VOL_*`: `SPACEUSED` (NOT size-free on space-sharing volumes),
//!   `QUOTA_SIZE`, `RESERVED_SIZE`, `CAPABILITIES`, `UUID`, `MOUNTFLAGS`,
//!   `FSTYPENAME`, `MOUNTPOINT`, `NAME`, `MOUNTEDDEVICE`, `ATTRIBUTES`.
//! - [`sample_volumes`] — one [`VolumeInfo`] per *unique volume*, deduped
//!   by `(fstypename, mount_uuid)` so firmlink aliases collapse to a
//!   single entry (spec §6.1: "dedupe firmlinks by volume UUID").
//! - [`VolumeInfo::container_pool_key`] — the APFS container-pool dedup
//!   key: all mounts in one APFS container report identical
//!   `(f_blocks, f_bfree, f_bavail)` → forecast once per pool (§7.1).
//!
//! # Purgeable estimate
//!
//! `NSURLVolumeAvailableCapacityForImportantUsage` requires Foundation,
//! which this crate deliberately does not link (libc-only FFI boundary).
//! Instead [`PurgeableEstimator`] is a trait the daemon implements
//! (e.g. via a Foundation helper process or `NSURL` in an adapter crate);
//! [`sample_volumes`] leaves `purgeable_estimate_bytes = None` and
//! [`sample_volumes_with`] lets the caller inject estimates. The field is
//! documented as estimate-only and cached 60–300s per spec §6.1.
//!
//! # APFS container id caveat
//!
//! `ATTR_VOL_UUID` yields the *volume* UUID. There is no getattrlist/statfs
//! attribute exposing the APFS *container* UUID, so `container_id` is left
//! `None`; forecast pooling uses [`VolumeInfo::container_pool_key`] computed
//! from the shared `(total, free)` statfs triple instead (spec §7.1 dedup
//! rule). `VolumeKey.container_id` in core stays `None` for the same reason.

use std::collections::HashMap;
use std::ffi::CStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::attrs::{self, AttrSet, AttrSpec, VolCapabilities};
use crate::error::{last_errno, Result};

// ---------------------------------------------------------------------------
// FsKind — local mirror of core::volume::FsKind (adapter maps later).
// ---------------------------------------------------------------------------

/// Filesystem kind classification (mirrors `hmcm_core::volume::FsKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FsKind {
    Apfs,
    Hfs,
    Exfat,
    Smbfs,
    Other,
}

impl FsKind {
    pub fn from_fstypename(name: &str) -> Self {
        match name {
            "apfs" | "apfsx" => FsKind::Apfs,
            "hfs" | "mtmfs" => FsKind::Hfs,
            "exfat" | "msdos" => FsKind::Exfat,
            "smbfs" | "nfs" | "webdav" | "osxfuse" | "macfuse" => FsKind::Smbfs,
            _ => FsKind::Other,
        }
    }
}

// ---------------------------------------------------------------------------
// Mount table (getmntinfo)
// ---------------------------------------------------------------------------

/// One raw mount-table entry from `getmntinfo`.
#[derive(Clone, Debug)]
pub struct MountEntry {
    /// `f_mntonname` — where the volume is mounted.
    pub mount_point: PathBuf,
    /// `f_fstypename` — e.g. "apfs", "hfs", "smbfs".
    pub fstypename: String,
    /// `f_mntfromname` — mounted device/URL.
    pub mntfromname: String,
    /// Raw `f_flags` (MNT_* bits).
    pub flags: u32,
    /// `f_bsize * f_blocks` etc. — see [`MountEntry::total_bytes`].
    pub bsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
}

impl MountEntry {
    /// Total bytes in the filesystem (`f_blocks * f_bsize`).
    /// On APFS this is the *container pool* size shared by all volumes in
    /// the container.
    pub fn total_bytes(&self) -> u64 {
        self.blocks.saturating_mul(self.bsize)
    }
    /// Raw free bytes (`f_bfree * f_bsize`) — diagnostic only (§7.1).
    pub fn free_bytes(&self) -> u64 {
        self.bfree.saturating_mul(self.bsize)
    }
    /// Available-to-caller bytes (`f_bavail * f_bsize`) — THE forecast /
    /// headroom input (§6.1, §7.1, §23.1).
    pub fn avail_bytes(&self) -> u64 {
        self.bavail.saturating_mul(self.bsize)
    }
    /// `MNT_RDONLY` set?
    pub fn read_only(&self) -> bool {
        self.flags & (libc::MNT_RDONLY as u32) != 0
    }
}

/// A non-system volume mounted under `/Volumes`, observed only.
///
/// `sizes` uses `ATTR_VOL_SPACEUSED` (per-volume used bytes; on APFS it is
/// NOT the pool size). `None` is reported honestly, never as zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalVolume {
    pub mount_point: PathBuf,
    pub fstypename: String,
    pub used_bytes: Option<u64>,
    pub read_only: bool,
}

/// Filter a raw mount table for report-only external volumes under
/// `/Volumes`. Deliberately conservative:
///
/// - the mount point must be a DIRECT child of `/Volumes` (this excludes
///   the firmlinked system volumes and their mount aliases);
/// - remote (`!MNT_LOCAL`) and `MNT_AUTOMOUNTED` mounts are skipped
///   (network behavior is different and v1 never mutates across volumes);
/// - an unreadable volume still appears with `used_bytes: None` — the
///   mount-table record itself is the observation.
///
/// No filesystem walk, stat or mutation happens here. `used_bytes`
/// comes from the caller's `volume_attrs` probe, which is also read-only.
pub fn external_volumes(
    mounts: &[MountEntry],
    attrs: impl Fn(&Path) -> Option<u64>,
) -> Vec<ExternalVolume> {
    let mut out: Vec<ExternalVolume> = mounts
        .iter()
        .filter(|m| {
            let ok = m
                .mount_point
                .parent()
                .is_some_and(|p| p == Path::new("/Volumes"));
            ok && m.mount_point.components().count() == 3
                // libc has no MNT_NETWORK constant; MNT_LOCAL is the
                // reliable inverse (network mounts do not set it).
                && m.flags & (libc::MNT_LOCAL as u32) != 0
                && m.flags & (libc::MNT_AUTOMOUNTED as u32) == 0
        })
        .map(|m| ExternalVolume {
            mount_point: m.mount_point.clone(),
            fstypename: m.fstypename.clone(),
            used_bytes: attrs(&m.mount_point),
            read_only: m.read_only(),
        })
        .collect();
    out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    out
}

/// Convert a NUL-terminated fixed char array (statfs path fields) to a
/// PathBuf without UTF-8 lossiness.
fn path_from_cstr_array<const N: usize>(raw: &[libc::c_char; N]) -> PathBuf {
    // SAFETY: statfs char arrays are NUL-terminated within N bytes.
    let bytes = unsafe { CStr::from_ptr(raw.as_ptr()) }.to_bytes();
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

fn fixed_str<const N: usize>(raw: &[libc::c_char; N]) -> String {
    // SAFETY: statfs char arrays are NUL-terminated within N bytes.
    unsafe { CStr::from_ptr(raw.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

/// Mount list via `getfsstat` into a caller-allocated buffer.
///
/// NOT `getmntinfo`: on macOS 26.4 the kernel/libsystem caches the
/// getmntinfo result buffer internally and returns the SAME pointer on
/// repeat calls — a second `free(3)` aborts the process
/// (`_xzm_free_abort`, verified empirically; see
/// `tests/debug_attrs.rs::raw_getmntinfo_twice`). `getfsstat` takes a
/// caller buffer, has no hidden ownership, and behaves identically.
pub fn list_mounts() -> Result<Vec<MountEntry>> {
    // probe count
    let n = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, 0) };
    if n < 0 {
        return Err(last_errno("getfsstat"));
    }
    if n == 0 {
        return Ok(Vec::new());
    }
    let sz = std::mem::size_of::<libc::statfs>();
    let bufsize = (n as usize) * sz;
    let mntbuf = unsafe { libc::malloc(bufsize) } as *mut libc::statfs;
    if mntbuf.is_null() {
        return Err(last_errno("malloc"));
    }
    // SAFETY: mntbuf is a valid allocation of bufsize bytes; getfsstat
    // writes at most bufsize bytes of statfs entries.
    let filled = unsafe { libc::getfsstat(mntbuf, bufsize as libc::c_int, 0) };
    if filled < 0 {
        unsafe { libc::free(mntbuf as *mut libc::c_void) };
        return Err(last_errno("getfsstat"));
    }
    // SAFETY: mntbuf points to `filled` valid statfs entries.
    let slice = unsafe { std::slice::from_raw_parts(mntbuf, filled as usize) };
    let mut out = Vec::with_capacity(filled as usize);
    for st in slice {
        out.push(MountEntry {
            mount_point: path_from_cstr_array(&st.f_mntonname),
            fstypename: fixed_str(&st.f_fstypename),
            mntfromname: fixed_str(&st.f_mntfromname),
            flags: st.f_flags,
            bsize: st.f_bsize as u64,
            blocks: st.f_blocks,
            bfree: st.f_bfree,
            bavail: st.f_bavail,
        });
    }
    // SAFETY: mntbuf was allocated by malloc above; free exactly once.
    unsafe { libc::free(mntbuf as *mut libc::c_void) };
    Ok(out)
}

// ---------------------------------------------------------------------------
// Volume attributes (getattrlist ATTR_VOL_*)
// ---------------------------------------------------------------------------

/// The ATTR_VOL_* set requested by [`volume_attrs`].
pub const VOLUME_ATTR_SPEC: AttrSpec = AttrSpec::new().vol(
    attrs::vol::FSTYPENAME
        | attrs::vol::UUID
        | attrs::vol::CAPABILITIES
        | attrs::vol::MOUNTFLAGS
        | attrs::vol::MOUNTEXTFLAGS
        | attrs::vol::SPACEUSED
        | attrs::vol::QUOTA_SIZE
        | attrs::vol::RESERVED_SIZE
        | attrs::vol::SIZE
        | attrs::vol::SPACEFREE
        | attrs::vol::SPACEAVAIL
        | attrs::vol::NAME
        | attrs::vol::MOUNTPOINT
        | attrs::vol::MOUNTEDDEVICE
        | attrs::vol::ATTRIBUTES,
);

/// `getattrlist(path, ATTR_VOL_*)` — volume attributes for the filesystem
/// containing `path`. Follows symlinks (mount points are not symlinks in
/// practice; pass through `attrs::getattrlist` with `fsopt::NOFOLLOW` if
/// lstat semantics are ever needed).
pub fn volume_attrs(path: &Path) -> Result<AttrSet> {
    attrs::getattrlist(path, &VOLUME_ATTR_SPEC, 0)
}

// ---------------------------------------------------------------------------
// VolumeInfo + sampling
// ---------------------------------------------------------------------------

/// Per-volume sample input — local mirror of spec §7.1 `VolumeSample`
/// (minus timestamp/coverage, which the daemon layer adds).
#[derive(Clone, Debug)]
pub struct VolumeInfo {
    /// Where this volume is mounted (display/dedup fallback only).
    pub mount_point: PathBuf,
    /// `f_fstypename` / `ATTR_VOL_FSTYPENAME` — "apfs" | "hfs" | …
    pub fstypename: String,
    /// Filesystem kind classification.
    pub fs_kind: FsKind,
    /// `ATTR_VOL_UUID` formatted as a hyphenated UUID string — the stable
    /// volume identity (spec §21.2: mount_point is display-only).
    pub mount_uuid: Option<String>,
    /// APFS container reference — always `None` today (no API exposes it;
    /// see module docs). Kept for forward compatibility with core's
    /// `VolumeKey.container_id`.
    pub container_id: Option<String>,
    /// `f_blocks * f_bsize` — shared pool size on APFS.
    pub container_total_bytes: u64,
    /// `f_bfree * f_bsize` — diagnostic only.
    pub container_free_bytes: u64,
    /// `f_bavail * f_bsize` — HEADROOM = forecast input (§7.1).
    pub container_avail_bytes: u64,
    /// `ATTR_VOL_SPACEUSED` — used bytes on *this* volume.
    pub volume_used_bytes: Option<u64>,
    /// `ATTR_VOL_QUOTA_SIZE`.
    pub quota_bytes: Option<u64>,
    /// `ATTR_VOL_RESERVED_SIZE`.
    pub reserve_bytes: Option<u64>,
    /// Purgeable-space estimate (importantUsage − availableCapacity).
    /// `None` unless a [`PurgeableEstimator`] supplied one — see module docs.
    pub purgeable_estimate_bytes: Option<u64>,
    /// `ATTR_VOL_CAPABILITIES` decoded.
    pub capabilities: Option<VolCapabilities>,
    /// `ATTR_VOL_MOUNTFLAGS` raw word (MNT_* bits).
    pub mount_flags: Option<u32>,
    /// `MNT_RDONLY` from mount flags or statfs flags.
    pub read_only: bool,
    /// Full parsed ATTR_VOL_* result for advanced callers.
    pub attrs: Option<AttrSet>,
}

impl VolumeInfo {
    /// Effective headroom = `min(container_avail, quota_remaining)` when a
    /// quota exists (spec §7.1 APFS quota rule).
    pub fn effective_headroom(&self) -> u64 {
        let avail = self.container_avail_bytes;
        match self.quota_bytes {
            // APFS reports QUOTA_SIZE=0 when no quota is set — treat 0 as
            // "no quota" or every volume would clamp headroom to 0.
            Some(quota) if quota > 0 => {
                let used = self.volume_used_bytes.unwrap_or(0);
                avail.min(quota.saturating_sub(used))
            }
            _ => avail,
        }
    }

    /// Available headroom as a percentage of container total (0..100).
    pub fn avail_pct(&self) -> f64 {
        if self.container_total_bytes == 0 {
            return 0.0;
        }
        (self.effective_headroom() as f64 / self.container_total_bytes as f64) * 100.0
    }

    /// APFS container-pool dedup key: identical `(fstypename, total, free)`
    /// ⇒ same container pool ⇒ forecast once (spec §7.1). NOTE: `free`
    /// drifts over time — this key is for *within-sample* grouping only,
    /// never persisted as identity.
    pub fn container_pool_key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.fstypename, self.container_total_bytes, self.container_free_bytes
        )
    }

    /// Volume identity key for firmlink dedup: `(fstypename, uuid)` when
    /// the UUID is known, else `(fstypename, mount_point)` (weakest).
    pub fn volume_key(&self) -> (String, String) {
        (
            self.fstypename.clone(),
            self.mount_uuid
                .clone()
                .unwrap_or_else(|| self.mount_point.to_string_lossy().into_owned()),
        )
    }
}

/// Pluggable purgeable-space estimator. The daemon/adapter implements this
/// (Foundation `NSURL` bridge or cached values); the platform layer never
/// links Foundation itself.
pub trait PurgeableEstimator {
    /// Estimate purgeable bytes on `vol`. Return `None` when unknown —
    /// callers must treat `None` as "no estimate", never as zero.
    fn estimate(&self, vol: &VolumeInfo) -> Option<u64>;
}

/// Estimator that always returns `None` (default — no Foundation dep).
pub struct NullPurgeableEstimator;
impl PurgeableEstimator for NullPurgeableEstimator {
    fn estimate(&self, _vol: &VolumeInfo) -> Option<u64> {
        None
    }
}

fn cstr_bytes(raw: &[u8]) -> &[u8] {
    match raw.iter().position(|&b| b == 0) {
        Some(i) => &raw[..i],
        None => raw,
    }
}

fn bytes_to_string(raw: Option<&[u8]>) -> Option<String> {
    raw.map(|b| String::from_utf8_lossy(cstr_bytes(b)).into_owned())
}

/// Format a 16-byte uuid_t as `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
pub fn format_uuid(uuid: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0], uuid[1], uuid[2], uuid[3], uuid[4], uuid[5], uuid[6], uuid[7],
        uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]
    )
}

/// Sample every mounted volume, deduped by volume identity.
///
/// Algorithm:
/// 1. `getmntinfo` for the mount table (statfs triple per mount).
/// 2. `getattrlist(ATTR_VOL_*)` per mount point for UUID/caps/spaceused.
///    Failures degrade gracefully: the mount is still reported with
///    `attrs: None` and `mount_uuid: None` (falls back to mount-point key).
/// 3. Firmlink/alias dedup on `(fstypename, mount_uuid)`; when the same
///    volume appears at multiple mount points the entry mounted at `/`
///    wins as `mount_point` (display-only per §21.2).
/// 4. `purgeable_estimate_bytes` is `None` — use [`sample_volumes_with`]
///    to inject estimates.
pub fn sample_volumes() -> Result<Vec<VolumeInfo>> {
    sample_volumes_with(&NullPurgeableEstimator)
}

/// [`sample_volumes`] with a caller-supplied [`PurgeableEstimator`].
pub fn sample_volumes_with(est: &dyn PurgeableEstimator) -> Result<Vec<VolumeInfo>> {
    let mounts = list_mounts()?;
    let mut by_key: HashMap<(String, String), usize> = HashMap::new();
    let mut out: Vec<VolumeInfo> = Vec::new();

    for m in mounts {
        // getattrlist on the mount point yields that volume's attrs.
        let attrs = volume_attrs(&m.mount_point).ok();

        let fstypename = attrs
            .as_ref()
            .and_then(|a| bytes_to_string(a.vol_fstypename.as_deref()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| m.fstypename.clone());
        let mount_uuid = attrs
            .as_ref()
            .and_then(|a| a.vol_uuid.as_ref().map(format_uuid));
        let fs_kind = FsKind::from_fstypename(&fstypename);

        let key = (
            fstypename.clone(),
            mount_uuid
                .clone()
                .unwrap_or_else(|| m.mount_point.to_string_lossy().into_owned()),
        );

        if let Some(&idx) = by_key.get(&key) {
            // Firmlink alias: keep "/" as the display mount_point if this
            // duplicate is the root mount.
            if m.mount_point == Path::new("/") {
                out[idx].mount_point = m.mount_point.clone();
            }
            continue;
        }

        let mount_flags = attrs.as_ref().and_then(|a| a.vol_mountflags);
        let read_only = mount_flags
            .map(|f| f & (libc::MNT_RDONLY as u32) != 0)
            .unwrap_or_else(|| m.read_only());

        let info = VolumeInfo {
            mount_point: m.mount_point.clone(),
            fstypename,
            fs_kind,
            mount_uuid,
            container_id: None,
            container_total_bytes: m.total_bytes(),
            container_free_bytes: m.free_bytes(),
            container_avail_bytes: m.avail_bytes(),
            volume_used_bytes: attrs.as_ref().and_then(|a| a.vol_spaceused),
            quota_bytes: attrs.as_ref().and_then(|a| a.vol_quota_size),
            reserve_bytes: attrs.as_ref().and_then(|a| a.vol_reserved_size),
            purgeable_estimate_bytes: None, // filled below via estimator
            capabilities: attrs.as_ref().and_then(|a| a.vol_capabilities),
            mount_flags,
            read_only,
            attrs,
        };
        by_key.insert(key, out.len());
        out.push(info);
    }

    // Purgeable estimates are per-volume; estimator sees the final info.
    for v in out.iter_mut() {
        v.purgeable_estimate_bytes = est.estimate(v);
    }
    Ok(out)
}

/// Convenience: group sampled volumes into APFS container pools.
/// Returns `pool_key → Vec<volume indices>` — the forecast dedup structure
/// from spec §7.1/§23.1.
pub fn container_pools(volumes: &[VolumeInfo]) -> HashMap<String, Vec<usize>> {
    let mut pools: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, v) in volumes.iter().enumerate() {
        pools.entry(v.container_pool_key()).or_default().push(i);
    }
    pools
}

#[cfg(test)]
mod external_volume_tests {
    use super::*;

    fn mount(path: &str, fstype: &str, flags: u32) -> MountEntry {
        MountEntry {
            mount_point: PathBuf::from(path),
            fstypename: fstype.into(),
            mntfromname: String::new(),
            flags,
            bsize: 4096,
            blocks: 1000,
            bfree: 500,
            bavail: 400,
        }
    }

    #[test]
    fn only_direct_non_network_volumes_children_are_observed() {
        let mounts = vec![
            mount("/", "apfs", 0),
            mount("/System/Volumes/Data", "apfs", 0),
            mount("/Volumes", "apfs", 0),
            mount("/Volumes/Backup", "apfs", libc::MNT_LOCAL as u32),
            mount("/Volumes/USB", "exfat", libc::MNT_LOCAL as u32),
            mount("/Volumes/USB/nested", "apfs", 0),
            mount("/Volumes/Net", "smbfs", 0),
            mount("/Volumes/Auto", "apfs", libc::MNT_AUTOMOUNTED as u32),
            mount(
                "/Volumes/RO",
                "hfs",
                libc::MNT_LOCAL as u32 | libc::MNT_RDONLY as u32,
            ),
        ];
        let seen = external_volumes(&mounts, |p| {
            (p.file_name().and_then(|n| n.to_str()) == Some("Backup")).then_some(7_000)
        });
        let paths: Vec<_> = seen.iter().map(|v| v.mount_point.as_path()).collect();
        assert_eq!(
            paths,
            [
                Path::new("/Volumes/Backup"),
                Path::new("/Volumes/RO"),
                Path::new("/Volumes/USB"),
            ]
        );
        assert_eq!(seen[0].used_bytes, Some(7_000));
        assert_eq!(
            seen[1].used_bytes, None,
            "unreadable volume is not zero bytes"
        );
        assert!(seen[1].read_only);
        assert_eq!(seen[2].fstypename, "exfat");
    }
}
