use serde::{Deserialize, Serialize};
use std::ffi::OsString;

use crate::volume::VolumeId;

/// Filesystem object kind (entry type — NOT the volume fs type; that is
/// `volume::FsKind`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Dir,
    #[default]
    Symlink,
    Other,
}

/// Filesystem identity of a single entry (dev+ino). Used for fingerprints
/// and hardlink dedup — NEVER for volume identity (APFS volume groups share
/// st_dev; use `VolumeKey`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FsIdentity {
    pub dev: u64,
    pub ino: u64,
    pub kind: EntryKind,
}

bitflags::bitflags! {
    /// Per-entry filesystem flags. Values verified against XNU `sys/stat.h`
    /// (spec §21.1 v2.1 fix — SF_* were previously mis-declared with UF_*
    /// values). Probe test asserts each bit against SDK headers on target OS.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct FsFlags: u32 {
        const UF_NODUMP      = 0x0000_0001;
        const UF_IMMUTABLE   = 0x0000_0002;
        const UF_APPEND      = 0x0000_0004;
        const UF_OPAQUE      = 0x0000_0008;
        const UF_COMPRESSED  = 0x0000_0020;
        const UF_TRACKED     = 0x0000_0040;
        const UF_DATAVAULT   = 0x0000_0080;
        const UF_HIDDEN      = 0x0000_8000;
        const SF_ARCHIVED    = 0x0001_0000;
        const SF_IMMUTABLE   = 0x0002_0000;
        const SF_APPEND      = 0x0004_0000;
        const SF_RESTRICTED  = 0x0008_0000;
        const SF_NOUNLINK    = 0x0010_0000;
        const SF_SNAPSHOT    = 0x0020_0000;
        const SF_FIRMLINK    = 0x0080_0000;
        const SF_DATALESS    = 0x4000_0000;
    }
}

impl Default for FsFlags {
    fn default() -> Self {
        FsFlags::empty()
    }
}
impl std::fmt::Debug for FsFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FsFlags({:#x})", self.bits())
    }
}

/// THE single veto set — walker, classifier, planner, L4 revalidation,
/// quarantine_move_safe, and DeleteTree descendant audit ALL use this const.
/// No section may keep its own flag list (spec v2.2 P0.2).
/// SF_FIRMLINK is NOT a veto — it resolves to alias target then re-checks.
/// SF_RESTRICTED/SF_SNAPSHOT/SF_ARCHIVED: informational, not vetoes.
pub const HARD_VETO_FLAGS: FsFlags = FsFlags::from_bits_truncate(
    FsFlags::SF_DATALESS.bits()
        | FsFlags::SF_NOUNLINK.bits()
        | FsFlags::SF_IMMUTABLE.bits()
        | FsFlags::SF_APPEND.bits()
        | FsFlags::UF_IMMUTABLE.bits()
        | FsFlags::UF_APPEND.bits(),
);

/// Per-file metadata via getattrlistbulk/getattrlist (spec §21.1).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FsMeta {
    pub name: OsString,
    pub kind: EntryKind,
    /// st_size / ATTR_FILE_DATALENGTH
    pub logical_data_bytes: u64,
    /// ATTR_FILE_TOTALSIZE (incl resource fork)
    pub logical_allfork_bytes: u64,
    /// ATTR_FILE_ALLOCSIZE or st_blocks*512 — UPPER BOUND for reclaimable
    pub allocated_bytes: u64,
    /// ATTR_CMNEXT_PRIVATESIZE — clone/snapshot-aware estimate (Option)
    pub private_bytes_est: Option<u64>,
    pub fs_flags: FsFlags,
    /// EF_IS_SPARSE | EF_IS_PURGEABLE | EF_SHARES_ALL_BLOCKS …
    pub ext_flags: Option<u64>,
    pub clone_id: Option<u64>,
    pub clone_refcnt: Option<u32>,
    /// derived: fs_flags & SF_DATALESS — never read such entries
    pub dataless: bool,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    /// st_nlink — needed to prove no hardlink escapes the cleanup unit
    pub nlink: u32,
    pub volume_id: VolumeId,
    /// ATTR_CMNEXT_LINKID or ino fallback — preferred dedup key over ino
    pub file_id: u64,
}

impl FsMeta {
    /// True when any HARD_VETO_FLAGS bit is set. Used by walker, classifier,
    /// planner, L4 revalidation, quarantine_move_safe and DeleteTree audit.
    pub fn has_hard_veto(&self) -> bool {
        self.fs_flags.intersects(HARD_VETO_FLAGS)
    }
}
