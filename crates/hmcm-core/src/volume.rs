use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::clock::Timestamp;

/// Volume identity — NEVER st_dev (shared across APFS volume groups).
/// PartialEq/Eq/Hash are over (fstypename, mount_uuid, container_id) ONLY —
/// mount_point_display is display-only metadata (spec §21.2 v2.1).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct VolumeKey {
    /// "apfs" | "hfs" | "exfat" | "smbfs" …
    pub fstypename: String,
    /// ATTR_VOL_UUID — stable identity
    pub mount_uuid: Option<String>,
    /// APFS container reference if known
    pub container_id: Option<String>,
    /// Display-only: automount/remount can change the path; uuid is the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_point_display: Option<PathBuf>,
}

impl VolumeKey {
    /// Filesystem kind classification for policy/forecast decisions.
    pub fn fs_kind(&self) -> FsKind {
        match self.fstypename.as_str() {
            "apfs" => FsKind::Apfs,
            "hfs" => FsKind::Hfs,
            "apfsx" => FsKind::Apfs,
            _ => FsKind::Other,
        }
    }
}

impl PartialEq for VolumeKey {
    fn eq(&self, other: &Self) -> bool {
        self.fstypename == other.fstypename
            && self.mount_uuid == other.mount_uuid
            && self.container_id == other.container_id
    }
}
impl Eq for VolumeKey {}
impl std::hash::Hash for VolumeKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.fstypename.hash(state);
        self.mount_uuid.hash(state);
        self.container_id.hash(state);
    }
}
impl std::fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VolumeKey({}:{:?}:{:?}@{:?})",
            self.fstypename, self.mount_uuid, self.container_id, self.mount_point_display
        )
    }
}

/// Stable per-entry volume tag carried inside FsMeta / fingerprints.
/// For APFS volumes in one container this is the container id; falls back
/// to mount uuid; final fallback is fstypename+display mount (weakest).
pub type VolumeId = String;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FsKind {
    Apfs,
    Hfs,
    Exfat,
    Smbfs,
    Other,
}

bitflags::bitflags! {
    /// Volume capability flags (ATTR_VOL_CAPABILITIES). Check caps, not OS
    /// version — several RENAME_*/resolve flags exist only on newer kernels
    /// and are silently ignored when unsupported (spec §6.1/§6.2).
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct FsCaps: u32 {
        const CASE_SENSITIVE   = 1 << 0;
        const CASE_PRESERVING  = 1 << 1;
        const CLONE            = 1 << 2;
        const SNAPSHOT         = 1 << 3;
        const SPARSE_FILES     = 1 << 4;
        const RENAME_SWAP      = 1 << 5;
        const RENAME_EXCL      = 1 << 6;
        const COPYFILE         = 1 << 7;
        const PUNCHHOLE        = 1 << 8;
        const XATTR            = 1 << 9;
        /// O_NOFOLLOW_ANY / openat2-style beneath-resolution available (11+)
        const NOFOLLOW_ANY     = 1 << 10;
        /// O_RESOLVE_BENEATH / AT_RESOLVE_BENEATH / RENAME_RESOLVE_BENEATH (26+)
        const RESOLVE_BENEATH  = 1 << 11;
    }
}

impl Default for FsCaps {
    fn default() -> Self {
        FsCaps::empty()
    }
}
impl std::fmt::Debug for FsCaps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FsCaps({:#x})", self.bits())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PressureLevel {
    Unknown,
    Green,
    Yellow,
    Orange,
    Red,
    Critical,
}

impl PressureLevel {
    /// Ordering rank for hysteresis comparisons. Unknown NEVER participates
    /// in ordering comparisons (spec §23.1) — callers keep last level.
    pub fn rank(self) -> Option<u8> {
        match self {
            PressureLevel::Unknown => None,
            PressureLevel::Green => Some(0),
            PressureLevel::Yellow => Some(1),
            PressureLevel::Orange => Some(2),
            PressureLevel::Red => Some(3),
            PressureLevel::Critical => Some(4),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trigger {
    Clear,
    EarlyWarning,
    DeepScan,
    PreemptiveCleanup,
    EmergencyReclaim,
}

/// Coverage detail for a single volume sample (TCC/network/fs quirks).
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct SampleCoverage {
    pub statfs_ok: bool,
    pub getattrlist_ok: bool,
    pub purgeable_known: bool,
    pub notes: Vec<String>,
}

/// One volume sample — the forecast input (spec §7.1/§21.2).
/// `container_avail_bytes` (f_bavail*f_bsize) is THE headroom metric;
/// `container_free_bytes` is diagnostic only; neither includes purgeable.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VolumeSample {
    pub volume: VolumeKey,
    pub ts: Timestamp,
    /// f_blocks*f_bsize — shared pool on APFS
    pub container_total_bytes: u64,
    /// f_bfree*f_bsize — diagnostic only
    pub container_free_bytes: u64,
    /// f_bavail*f_bsize — HEADROOM = forecast input
    pub container_avail_bytes: u64,
    pub volume_used_bytes: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub reserve_bytes: Option<u64>,
    /// NSURL importantUsage - availableCapacity (cached estimate)
    pub purgeable_est_bytes: Option<u64>,
    pub fs_kind: FsKind,
    pub fs_caps: FsCaps,
    pub read_only: bool,
    pub coverage: SampleCoverage,
}

impl VolumeSample {
    /// Effective headroom = min(container_avail, quota_remaining) when a
    /// quota exists (spec §7.1 APFS quota rule).
    pub fn effective_headroom(&self) -> u64 {
        let avail = self.container_avail_bytes;
        match self.quota_bytes {
            Some(quota) => {
                // quota_remaining ≈ quota - volume_used (bounded below by 0)
                let used = self.volume_used_bytes.unwrap_or(0);
                let remaining = quota.saturating_sub(used);
                avail.min(remaining)
            }
            None => avail,
        }
    }

    /// Available as percentage of container total (0..100, saturating).
    pub fn avail_pct(&self) -> f64 {
        if self.container_total_bytes == 0 {
            return 0.0;
        }
        (self.effective_headroom() as f64 / self.container_total_bytes as f64) * 100.0
    }

    /// Two samples from the same APFS container share identical
    /// (f_blocks,f_bfree,f_bavail) → dedupe key for forecast pooling.
    pub fn container_pool_key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.volume.fstypename, self.container_total_bytes, self.container_free_bytes
        )
    }
}

/// Convenience: is this path's mount likely the boot Data volume?
/// Used by quarantine root preference ordering (display-only heuristic).
pub fn is_boot_volume_hint(mount: &Path) -> bool {
    mount == Path::new("/") || mount == Path::new("/System/Volumes/Data")
}
