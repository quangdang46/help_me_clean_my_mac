//! getattrlist family — `getattrlist`, `fgetattrlist`, `getattrlistat`
//! (spec §6.1 capability rows, §6.2 FFI list).
//!
//! # Buffer format (verified empirically on macOS 26.4 / arm64)
//!
//! Every call returns a buffer laid out as:
//!
//! ```text
//! [u32 record_len][attribute_data ...]
//! ```
//!
//! `record_len` is the total record size *including* the 4-byte length
//! field, rounded up with zero padding. `attribute_data` is a packed blob
//! of attributes in ascending bit order per group: common, vol, dir, file,
//! then fork (which carries the `ATTR_CMNEXT_*` extended-common attrs).
//!
//! When `ATTR_CMN_RETURNED_ATTRS` is requested (mandatory for
//! `getattrlistbulk`; our single-entry wrappers OR it in automatically),
//! the first 20 bytes of `attribute_data` are the *returned* attribute
//! bitmaps — one `u32` per group — telling exactly which attributes were
//! packed. Parsing is driven by those returned bitmaps, never by the
//! request, so unsupported attributes simply show up as absent `Option`s.
//!
//! Variable-length attributes (`ATTR_CMN_NAME`, `ATTR_CMN_FULLPATH`,
//! `ATTR_CMN_EXTENDED_SECURITY`, `ATTR_VOL_MOUNTPOINT`, `ATTR_VOL_NAME`,
//! `ATTR_VOL_MOUNTEDDEVICE`, `ATTR_VOL_FSTYPENAME`, `ATTR_CMNEXT_RELPATH`,
//! `ATTR_FILE_FORKLIST`) are stored as `attrreference_t`
//! `{ i32 attr_dataoffset, u32 attr_length }`. On this platform
//! `attr_dataoffset` is relative to the attrreference field **itself**
//! (verified: `abs = field_pos + offset`), NOT to the start of
//! `attribute_data`. We resolve and bounds-check every reference.
//!
//! # Safety
//!
//! All `unsafe` is confined to thin extern calls below. Returned buffers
//! are only read through bounds-checked cursors; any deviation from the
//! kernel contract surfaces as `MacOsError::Parse`, never UB.
//!
//! NOTE: `SF_*`/`UF_*` flag *values* are core's job (bead n3f) — this
//! module returns raw `u32` flag words only.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::Path;

use crate::error::{last_errno, MacOsError, Result};

// ---------------------------------------------------------------------------
// Attribute bit constants — sys/attr.h (macOS SDK), declared manually so the
// crate does not depend on bindgen. Values verified against
// MacOSX.sdk/usr/include/sys/attr.h on macOS 26.4.
// ---------------------------------------------------------------------------

/// `FSOPT_*` option bits accepted as the trailing `options` argument of the
/// getattrlist family (sys/attr.h).
pub mod fsopt {
    pub const NOFOLLOW: u32 = 0x0000_0001;
    pub const NOINMEMUPDATE: u32 = 0x0000_0002;
    pub const REPORT_FULLSIZE: u32 = 0x0000_0004;
    pub const PACK_INVAL_ATTRS: u32 = 0x0000_0008;
    /// Enables extended common attributes (`ATTR_CMN_GEN_COUNT`,
    /// `ATTR_CMN_DOCUMENT_ID`, and friends).
    pub const ATTR_CMN_EXTENDED: u32 = 0x0000_0020;
    pub const RETURN_REALDEV: u32 = 0x0000_0200;
    pub const NOFOLLOW_ANY: u32 = 0x0000_0800;
    pub const RESOLVE_BENEATH: u32 = 0x0000_1000;
    pub const UNIQUE: u32 = 0x0000_2000;
}

/// Common attribute group bits (`ATTR_CMN_*`, sys/attr.h).
pub mod cmn {
    pub const NAME: u32 = 0x0000_0001;
    pub const DEVID: u32 = 0x0000_0002;
    pub const FSID: u32 = 0x0000_0004;
    pub const OBJTYPE: u32 = 0x0000_0008;
    pub const OBJTAG: u32 = 0x0000_0010;
    pub const OBJID: u32 = 0x0000_0020;
    pub const OBJPERMANENTID: u32 = 0x0000_0040;
    pub const PAROBJID: u32 = 0x0000_0080;
    pub const SCRIPT: u32 = 0x0000_0100;
    pub const CRTIME: u32 = 0x0000_0200;
    pub const MODTIME: u32 = 0x0000_0400;
    pub const CHGTIME: u32 = 0x0000_0800;
    pub const ACCTIME: u32 = 0x0000_1000;
    pub const BKUPTIME: u32 = 0x0000_2000;
    pub const FNDRINFO: u32 = 0x0000_4000;
    pub const OWNERID: u32 = 0x0000_8000;
    pub const GRPID: u32 = 0x0001_0000;
    pub const ACCESSMASK: u32 = 0x0002_0000;
    pub const FLAGS: u32 = 0x0004_0000;
    pub const GEN_COUNT: u32 = 0x0008_0000;
    pub const DOCUMENT_ID: u32 = 0x0010_0000;
    pub const USERACCESS: u32 = 0x0020_0000;
    pub const EXTENDED_SECURITY: u32 = 0x0040_0000;
    pub const UUID: u32 = 0x0080_0000;
    pub const GRPUUID: u32 = 0x0100_0000;
    pub const FILEID: u32 = 0x0200_0000;
    pub const PARENTID: u32 = 0x0400_0000;
    pub const FULLPATH: u32 = 0x0800_0000;
    pub const ADDEDTIME: u32 = 0x1000_0000;
    pub const ERROR: u32 = 0x2000_0000;
    pub const DATA_PROTECT_FLAGS: u32 = 0x4000_0000;
    /// Pseudo-attribute: when requested, the returned-attribute bitmap block
    /// (5 × u32) is prepended to `attribute_data`. Mandatory for
    /// `getattrlistbulk` (`ATTR_BULK_REQUIRED`).
    pub const RETURNED_ATTRS: u32 = 0x8000_0000;
}

/// Volume attribute group bits (`ATTR_VOL_*`, sys/attr.h).
pub mod vol {
    pub const FSTYPE: u32 = 0x0000_0001;
    pub const SIGNATURE: u32 = 0x0000_0002;
    pub const SIZE: u32 = 0x0000_0004;
    pub const SPACEFREE: u32 = 0x0000_0008;
    pub const SPACEAVAIL: u32 = 0x0000_0010;
    pub const MINALLOCATION: u32 = 0x0000_0020;
    pub const ALLOCATIONCLUMP: u32 = 0x0000_0040;
    pub const IOBLOCKSIZE: u32 = 0x0000_0080;
    pub const OBJCOUNT: u32 = 0x0000_0100;
    pub const FILECOUNT: u32 = 0x0000_0200;
    pub const DIRCOUNT: u32 = 0x0000_0400;
    pub const MAXOBJCOUNT: u32 = 0x0000_0800;
    pub const MOUNTPOINT: u32 = 0x0000_1000;
    pub const NAME: u32 = 0x0000_2000;
    pub const MOUNTFLAGS: u32 = 0x0000_4000;
    pub const MOUNTEDDEVICE: u32 = 0x0000_8000;
    pub const ENCODINGSUSED: u32 = 0x0001_0000;
    pub const CAPABILITIES: u32 = 0x0002_0000;
    pub const UUID: u32 = 0x0004_0000;
    pub const MOUNTEXTFLAGS: u32 = 0x0008_0000;
    pub const FSTYPENAME: u32 = 0x0010_0000;
    pub const FSSUBTYPE: u32 = 0x0020_0000;
    pub const OWNER: u32 = 0x0040_0000;
    pub const SPACEUSED: u32 = 0x0080_0000;
    pub const QUOTA_SIZE: u32 = 0x1000_0000;
    pub const RESERVED_SIZE: u32 = 0x2000_0000;
    pub const ATTRIBUTES: u32 = 0x4000_0000;
    pub const INFO: u32 = 0x8000_0000;
}

/// Directory attribute group bits (`ATTR_DIR_*`, sys/attr.h).
pub mod dir {
    pub const LINKCOUNT: u32 = 0x0000_0001;
    pub const ENTRYCOUNT: u32 = 0x0000_0002;
    pub const MOUNTSTATUS: u32 = 0x0000_0004;
    pub const ALLOCSIZE: u32 = 0x0000_0008;
    pub const IOBLOCKSIZE: u32 = 0x0000_0010;
    pub const DATALENGTH: u32 = 0x0000_0020;
}

/// File attribute group bits (`ATTR_FILE_*`, sys/attr.h).
pub mod file {
    pub const LINKCOUNT: u32 = 0x0000_0001;
    pub const TOTALSIZE: u32 = 0x0000_0002;
    pub const ALLOCSIZE: u32 = 0x0000_0004;
    pub const IOBLOCKSIZE: u32 = 0x0000_0008;
    /// Obsolete (HFS-specific); unsupported by the parser.
    pub const CLUMPSIZE: u32 = 0x0000_0010;
    pub const DEVTYPE: u32 = 0x0000_0020;
    /// Always zero per SDK docs; unsupported by the parser.
    pub const FILETYPE: u32 = 0x0000_0040;
    pub const FORKCOUNT: u32 = 0x0000_0080;
    pub const FORKLIST: u32 = 0x0000_0100;
    pub const DATALENGTH: u32 = 0x0000_0200;
    pub const DATAALLOCSIZE: u32 = 0x0000_0400;
    /// Obsolete extents attr; unsupported by the parser.
    pub const DATAEXTENTS: u32 = 0x0000_0800;
    pub const RSRCLENGTH: u32 = 0x0000_1000;
    pub const RSRCALLOCSIZE: u32 = 0x0000_2000;
    /// Obsolete extents attr; unsupported by the parser.
    pub const RSRCEXTENTS: u32 = 0x0000_4000;
}

/// Fork/extended-common attribute bits. Per sys/attr.h, `ATTR_CMNEXT_*`
/// bits live in the **forkattr** bitmap of the attrlist.
pub mod cmnext {
    /// Deprecated fork attr; unsupported by the parser.
    pub const FORK_TOTALSIZE: u32 = 0x0000_0001;
    /// Deprecated fork attr; unsupported by the parser.
    pub const FORK_ALLOCSIZE: u32 = 0x0000_0002;
    pub const RELPATH: u32 = 0x0000_0004;
    pub const PRIVATESIZE: u32 = 0x0000_0008;
    pub const LINKID: u32 = 0x0000_0010;
    /// u32 flag; unsupported by the parser (not needed by HMCM).
    pub const NOFIRMLINKPATH: u32 = 0x0000_0020;
    pub const REALDEVID: u32 = 0x0000_0040;
    pub const REALFSID: u32 = 0x0000_0080;
    pub const CLONEID: u32 = 0x0000_0100;
    pub const EXT_FLAGS: u32 = 0x0000_0200;
    /// Unsupported by the parser.
    pub const RECURSIVE_GENCOUNT: u32 = 0x0000_0400;
    /// Unsupported by the parser.
    pub const ATTRIBUTION_TAG: u32 = 0x0000_0800;
    pub const CLONE_REFCNT: u32 = 0x0000_1000;
}

/// `ATTR_BULK_REQUIRED` — mandatory bits for `getattrlistbulk`.
pub const BULK_REQUIRED: u32 = cmn::NAME | cmn::RETURNED_ATTRS;

/// `ATTR_MAX_BUFFER` from sys/attr.h — kernel-side cap for a single
/// getattrlist record (unless long paths are enabled).
pub const ATTR_MAX_BUFFER: usize = 8192;
/// Buffer size used by our wrappers — comfortably above ATTR_MAX_BUFFER.
const CALL_BUF_SIZE: usize = 64 * 1024;

// VOL_CAP_FMT_* / VOL_CAP_INT_* — sys/attr.h capability bit values.
// `ATTR_VOL_CAPABILITIES` returns `vol_capabilities_attr_t`:
// capabilities[4] then valid[4]; set index 0 carries VOL_CAP_FMT_* bits,
// index 1 carries VOL_CAP_INT_* bits (verified against live output).
const VOL_CAP_FMT_CASE_SENSITIVE: u32 = 0x0000_0100;
const VOL_CAP_FMT_CASE_PRESERVING: u32 = 0x0000_0200;
const VOL_CAP_FMT_SPARSE_FILES: u32 = 0x0000_0040;
const VOL_CAP_FMT_SHARED_SPACE: u32 = 0x0080_0000;
const VOL_CAP_FMT_VOL_GROUPS: u32 = 0x0100_0000;
const VOL_CAP_FMT_SEALED: u32 = 0x0200_0000;
const VOL_CAP_INT_CLONE: u32 = 0x0001_0000;
const VOL_CAP_INT_SNAPSHOT: u32 = 0x0002_0000;
const VOL_CAP_INT_RENAME_SWAP: u32 = 0x0004_0000;
const VOL_CAP_INT_RENAME_EXCL: u32 = 0x0008_0000;
const VOL_CAP_INT_COPYFILE: u32 = 0x0000_0020;
const VOL_CAP_INT_PUNCHHOLE: u32 = 0x0080_0000;
const VOL_CAP_INT_EXTENDED_ATTR: u32 = 0x0000_4000;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// The five attribute-group bitmaps, in attrlist order.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct GroupBits {
    pub common: u32,
    pub vol: u32,
    pub dir: u32,
    pub file: u32,
    pub fork: u32,
}

impl GroupBits {
    /// Read one group's bitmap by index (0=common,1=vol,2=dir,3=file,4=fork).
    pub fn get(&self, group: usize) -> u32 {
        match group {
            0 => self.common,
            1 => self.vol,
            2 => self.dir,
            3 => self.file,
            _ => self.fork,
        }
    }
}

/// Which attributes to request.
#[derive(Clone, Copy, Default, Debug)]
pub struct AttrSpec {
    pub common: u32,
    pub vol: u32,
    pub dir: u32,
    pub file: u32,
    pub fork: u32,
}

impl AttrSpec {
    pub const fn new() -> Self {
        Self {
            common: 0,
            vol: 0,
            dir: 0,
            file: 0,
            fork: 0,
        }
    }
    pub const fn common(mut self, bits: u32) -> Self {
        self.common = bits;
        self
    }
    pub const fn vol(mut self, bits: u32) -> Self {
        self.vol = bits;
        self
    }
    pub const fn dir(mut self, bits: u32) -> Self {
        self.dir = bits;
        self
    }
    pub const fn file(mut self, bits: u32) -> Self {
        self.file = bits;
        self
    }
    pub const fn fork(mut self, bits: u32) -> Self {
        self.fork = bits;
        self
    }
}

/// `timespec` as returned by the kernel (16 bytes on LP64).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Timespec {
    pub sec: i64,
    pub nsec: i64,
}

impl Timespec {
    /// Nanoseconds since epoch as i128 (avoids i64 overflow).
    pub fn to_nanos_i128(&self) -> i128 {
        self.sec as i128 * 1_000_000_000 + self.nsec as i128
    }
    /// Milliseconds since epoch, saturating.
    pub fn to_millis(&self) -> i64 {
        self.sec
            .saturating_mul(1000)
            .saturating_add(self.nsec / 1_000_000)
    }
}

/// `ATTR_VOL_CAPABILITIES` payload: `vol_capabilities_attr_t` =
/// `capabilities[4]` + `valid[4]` (two `vol_capabilities_set_t` = u32[4]).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct VolCapabilities {
    /// capabilities[0..4] — raw bitmask sets.
    pub capabilities: [u32; 4],
    /// valid[0..4] — which capability bits are meaningful.
    pub valid: [u32; 4],
}

impl VolCapabilities {
    /// True when `bit` is set in `capabilities[set]` AND marked valid.
    pub fn has(&self, set: usize, bit: u32) -> bool {
        set < 4 && self.capabilities[set] & bit != 0 && self.valid[set] & bit != 0
    }
    // -- VOL_CAP_FMT_* (set 0) ------------------------------------------------
    pub fn case_sensitive(&self) -> bool {
        self.has(0, VOL_CAP_FMT_CASE_SENSITIVE)
    }
    pub fn case_preserving(&self) -> bool {
        self.has(0, VOL_CAP_FMT_CASE_PRESERVING)
    }
    pub fn sparse_files(&self) -> bool {
        self.has(0, VOL_CAP_FMT_SPARSE_FILES)
    }
    pub fn shared_space(&self) -> bool {
        self.has(0, VOL_CAP_FMT_SHARED_SPACE)
    }
    pub fn vol_groups(&self) -> bool {
        self.has(0, VOL_CAP_FMT_VOL_GROUPS)
    }
    pub fn sealed(&self) -> bool {
        self.has(0, VOL_CAP_FMT_SEALED)
    }
    // -- VOL_CAP_INT_* (set 1) ------------------------------------------------
    /// `VOL_CAP_INT_CLONE`. NB: named `clone` deliberately — pal.rs calls
    /// `caps.clone()` for this capability check; it shadows `Clone::clone`
    /// (this type is `Copy`, so the inherent method wins).
    #[allow(clippy::should_implement_trait)]
    pub fn clone(&self) -> bool {
        self.has(1, VOL_CAP_INT_CLONE)
    }
    pub fn snapshot(&self) -> bool {
        self.has(1, VOL_CAP_INT_SNAPSHOT)
    }
    pub fn rename_swap(&self) -> bool {
        self.has(1, VOL_CAP_INT_RENAME_SWAP)
    }
    pub fn rename_excl(&self) -> bool {
        self.has(1, VOL_CAP_INT_RENAME_EXCL)
    }
    pub fn copyfile(&self) -> bool {
        self.has(1, VOL_CAP_INT_COPYFILE)
    }
    pub fn punchhole(&self) -> bool {
        self.has(1, VOL_CAP_INT_PUNCHHOLE)
    }
    pub fn extended_attr(&self) -> bool {
        self.has(1, VOL_CAP_INT_EXTENDED_ATTR)
    }
}

/// Parsed attribute set. Every field is `Option` — absent means the
/// attribute was not requested, not returned by the filesystem, or (for
/// `attrreference` payloads) failed bounds checks.
#[derive(Clone, Debug, Default)]
pub struct AttrSet {
    /// Returned-attribute bitmaps (present iff `cmn::RETURNED_ATTRS` was
    /// requested and honoured).
    pub returned: Option<GroupBits>,

    // ---- common ---------------------------------------------------------
    /// `ATTR_CMN_NAME` — raw name bytes (relative for bulk entries).
    /// Includes the kernel's trailing NUL terminator; use
    /// [`AttrSet::name_bytes_trimmed`] / [`AttrSet::name_str`] for a
    /// NUL-free view.
    pub name: Option<Vec<u8>>,
    pub devid: Option<u32>,
    /// `fsid_t` — 8 raw bytes.
    pub fsid: Option<[u8; 8]>,
    pub objtype: Option<u32>,
    pub objtag: Option<u32>,
    pub objid: Option<u64>,
    pub objpermanentid: Option<u64>,
    pub parobjid: Option<u64>,
    pub script: Option<u32>,
    pub crtime: Option<Timespec>,
    pub modtime: Option<Timespec>,
    pub chgtime: Option<Timespec>,
    pub acctime: Option<Timespec>,
    pub bkuptime: Option<Timespec>,
    /// `ATTR_CMN_FNDRINFO` — 32 raw bytes (finder info + dates).
    pub fndrinfo: Option<[u8; 32]>,
    pub owner_id: Option<u32>,
    pub group_id: Option<u32>,
    pub access_mask: Option<u32>,
    /// Raw `st_flags`-equivalent word. Bit interpretation (SF_*/UF_*) is
    /// core's job — see bead n3f / spec §21.1.
    pub flags: Option<u32>,
    pub gen_count: Option<u32>,
    pub document_id: Option<u32>,
    pub user_access: Option<u32>,
    /// Resolved ACL bytes (`attrreference` payload).
    pub extended_security: Option<Vec<u8>>,
    pub uuid: Option<[u8; 16]>,
    pub grp_uuid: Option<[u8; 16]>,
    pub fileid: Option<u64>,
    pub parentid: Option<u64>,
    /// `ATTR_CMN_FULLPATH` resolved bytes.
    pub fullpath: Option<Vec<u8>>,
    pub addtime: Option<Timespec>,
    /// `ATTR_CMN_ERROR` — nonzero indicates a per-attribute error.
    pub error: Option<u32>,
    pub data_protect_flags: Option<u32>,

    // ---- volume ---------------------------------------------------------
    /// `ATTR_VOL_FSTYPE` — fs type number (`vfs_typenum`, u32).
    pub vol_fstype: Option<u32>,
    /// `ATTR_VOL_SIGNATURE` — on-disk signature word (u32).
    pub vol_signature: Option<u32>,
    pub vol_size: Option<u64>,
    pub vol_spacefree: Option<u64>,
    pub vol_spaceavail: Option<u64>,
    /// `ATTR_VOL_MINALLOCATION` — `off_t` (u64) per XNU pack table.
    pub vol_minallocation: Option<u64>,
    /// `ATTR_VOL_ALLOCATIONCLUMP` — `off_t` (u64); "not strictly true" per XNU.
    pub vol_allocationclump: Option<u64>,
    pub vol_ioblocksize: Option<u32>,
    /// Object counts are `uint32_t` per the XNU pack table.
    pub vol_objcount: Option<u32>,
    pub vol_filecount: Option<u32>,
    pub vol_dircount: Option<u32>,
    pub vol_maxobjcount: Option<u32>,
    /// `ATTR_VOL_MOUNTPOINT` resolved bytes.
    pub vol_mountpoint: Option<Vec<u8>>,
    /// `ATTR_VOL_NAME` resolved bytes (volume name, e.g. "Data").
    pub vol_name: Option<Vec<u8>>,
    /// `ATTR_VOL_MOUNTFLAGS` — raw mount flag word (MNT_* bits).
    pub vol_mountflags: Option<u32>,
    /// `ATTR_VOL_MOUNTEDDEVICE` resolved bytes.
    pub vol_mounteddevice: Option<Vec<u8>>,
    pub vol_encodingsused: Option<u64>,
    pub vol_capabilities: Option<VolCapabilities>,
    /// `ATTR_VOL_UUID` — 16 raw bytes.
    pub vol_uuid: Option<[u8; 16]>,
    /// `ATTR_VOL_MOUNTEXTFLAGS` — raw extended mount flags.
    pub vol_mountextflags: Option<u32>,
    /// `ATTR_VOL_FSTYPENAME` resolved bytes (NUL-terminated string).
    pub vol_fstypename: Option<Vec<u8>>,
    pub vol_fssubtype: Option<u32>,
    pub vol_owner: Option<u32>,
    /// `ATTR_VOL_SPACEUSED` — bytes used on this volume (NOT size-free on
    /// space-sharing volumes; spec §6.1).
    pub vol_spaceused: Option<u64>,
    pub vol_quota_size: Option<u64>,
    pub vol_reserved_size: Option<u64>,
    /// `ATTR_VOL_ATTRIBUTES` — {validattr, nativeattr} attribute_set pairs.
    pub vol_attributes: Option<(GroupBits, GroupBits)>,

    // ---- directory ------------------------------------------------------
    pub dir_linkcount: Option<u32>,
    pub dir_entrycount: Option<u32>,
    pub dir_mountstatus: Option<u32>,
    pub dir_allocsize: Option<u64>,
    pub dir_ioblocksize: Option<u32>,
    pub dir_datalength: Option<u64>,

    // ---- file -----------------------------------------------------------
    pub file_linkcount: Option<u32>,
    /// `ATTR_FILE_TOTALSIZE` — all forks.
    pub file_totalsize: Option<u64>,
    /// `ATTR_FILE_ALLOCSIZE` — allocated bytes (upper bound for reclaim).
    pub file_allocsize: Option<u64>,
    pub file_ioblocksize: Option<u32>,
    pub file_devtype: Option<u32>,
    pub file_forkcount: Option<u32>,
    /// `ATTR_FILE_FORKLIST` resolved bytes.
    pub file_forklist: Option<Vec<u8>>,
    /// `ATTR_FILE_DATALENGTH` — logical data-fork bytes.
    pub file_datalength: Option<u64>,
    pub file_dataallocsize: Option<u64>,
    pub file_rsrclength: Option<u64>,
    pub file_rsrcallocsize: Option<u64>,

    // ---- fork group / ATTR_CMNEXT_* (extended common) --------------------
    /// `ATTR_CMNEXT_RELPATH` resolved bytes.
    pub cmnext_relpath: Option<Vec<u8>>,
    /// `ATTR_CMNEXT_PRIVATESIZE` — clone/snapshot-aware size estimate.
    pub privatesize: Option<u64>,
    /// `ATTR_CMNEXT_LINKID` — preferred dedup key over inode number.
    pub linkid: Option<u64>,
    pub realdevid: Option<u32>,
    /// `ATTR_CMNEXT_REALFSID` — 8 raw bytes.
    pub realfsid: Option<[u8; 8]>,
    pub cloneid: Option<u64>,
    /// `ATTR_CMNEXT_EXT_FLAGS` — EF_* extended flags (sys/stat.h).
    pub ext_flags: Option<u64>,
    /// `ATTR_CMNEXT_RECURSIVE_GENCOUNT` — u64 generation count.
    pub recursive_gencount: Option<u64>,
    /// `ATTR_CMNEXT_ATTRIBUTION_TAG` — u64 attribution tag.
    pub attribution_tag: Option<u64>,
    pub clone_refcnt: Option<u32>,
    /// `ATTR_CMNEXT_NOFIRMLINKPATH` resolved bytes — path with firmlinks
    /// resolved (attrreference, verified 8-byte attrref on macOS 26.4).
    pub nofirmlinkpath: Option<Vec<u8>>,
}

impl AttrSet {
    /// Convenience: name bytes up to the first NUL. The kernel's
    /// `attrreference_t` length includes the trailing NUL terminator;
    /// filenames can never contain NUL so truncation is always safe.
    pub fn name_bytes_trimmed(&self) -> Option<&[u8]> {
        self.name.as_deref().map(|b| {
            let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
            &b[..end]
        })
    }

    /// Convenience: name as a UTF-8 lossy string (names may be arbitrary
    /// bytes on some filesystems). NUL terminator stripped.
    pub fn name_str(&self) -> Option<String> {
        self.name_bytes_trimmed()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }
}

// ---------------------------------------------------------------------------
// repr(C) attrlist — matches `struct attrlist` in sys/attr.h
// (u_short bitmapcount, u_int16_t reserved, 5 × u32 groups = 24 bytes).
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Attribute size table + cursor parser
// ---------------------------------------------------------------------------
/// Bounds-checked cursor over `attribute_data`.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
    /// Ranges of attrreference_t target blobs (name/path bytes etc.) —
    /// the kernel appends these after the inline attribute payload, so
    /// they must be excluded from the trailing-padding check.
    refs: Vec<(usize, usize)>,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8], pos: usize) -> Self {
        Self {
            buf,
            pos,
            refs: Vec::new(),
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos.checked_add(n).is_none_or(|e| e > self.buf.len()) {
            return Err(MacOsError::Parse(
                "getattrlist",
                format!(
                    "attr data overrun: need {} bytes at offset {}, buffer {}",
                    n,
                    self.pos,
                    self.buf.len()
                ),
            ));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    /// timespec = { i64 sec, i64 nsec } = 16 bytes.
    fn timespec(&mut self) -> Result<Timespec> {
        let sec = self.u64()? as i64;
        let nsec = self.u64()? as i64;
        Ok(Timespec { sec, nsec })
    }

    fn raw<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    /// Read an attrreference_t `{ i32 offset, u32 length }` and resolve the
    /// pointed-to bytes. `attr_dataoffset` is relative to the attrreference
    /// field's own position within `attribute_data` (verified empirically
    /// on macOS 26.4 — NOT relative to the start of attribute_data).
    fn attr_ref(&mut self) -> Result<Vec<u8>> {
        let field_pos = self.pos;
        let off = self.u32()? as i32 as i64;
        let len = self.u32()? as usize;
        if off < 0 {
            return Err(MacOsError::Parse(
                "getattrlist",
                "negative attr_dataoffset".into(),
            ));
        }
        let start = field_pos as i64 + off;
        let start_u = usize::try_from(start)
            .map_err(|_| MacOsError::Parse("getattrlist", "attr_dataoffset overflow".into()))?;
        let end = start_u.checked_add(len).ok_or_else(|| {
            MacOsError::Parse("getattrlist", "attrreference length overflow".into())
        })?;
        if end > self.buf.len() {
            return Err(MacOsError::Parse(
                "getattrlist",
                format!(
                    "attrreference out of bounds: field@{} off={} len={} buf={}",
                    field_pos,
                    off,
                    len,
                    self.buf.len()
                ),
            ));
        }
        self.refs.push((start_u, end));
        Ok(self.buf[start_u..end].to_vec())
    }

    /// ATTR_VOL_CAPABILITIES payload: capabilities[4] + valid[4] u32s.
    fn caps32(&mut self) -> Result<VolCapabilities> {
        let b = self.take(32)?;
        let mut capabilities = [0u32; 4];
        let mut valid = [0u32; 4];
        for i in 0..4 {
            capabilities[i] = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
            valid[i] = u32::from_le_bytes(b[16 + i * 4..20 + i * 4].try_into().unwrap());
        }
        Ok(VolCapabilities {
            capabilities,
            valid,
        })
    }

    /// ATTR_VOL_ATTRIBUTES payload: validattr attribute_set + nativeattr
    /// attribute_set = 2 × 5 u32 = 40 bytes.
    fn attrsets40(&mut self) -> Result<(GroupBits, GroupBits)> {
        let b = self.take(40)?;
        let rd = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        let gb = |base: usize| GroupBits {
            common: rd(base),
            vol: rd(base + 1),
            dir: rd(base + 2),
            file: rd(base + 3),
            fork: rd(base + 4),
        };
        Ok((gb(0), gb(5)))
    }
}

fn perr(msg: impl Into<String>) -> MacOsError {
    MacOsError::Parse("getattrlist", msg.into())
}

/// Volume-attribute emission order — the getattrlist(2) man-page order,
/// which differs from bitmap-bit order (SPACEUSED follows SPACEAVAIL;
/// FSTYPENAME/FSSUBTYPE/OWNER are emitted last). `ATTR_VOL_INFO` produces
/// no payload and is included only for completeness of the known-mask.
const VOL_ORDER: &[u32] = &[
    vol::FSTYPE,
    vol::SIGNATURE,
    vol::SIZE,
    vol::SPACEFREE,
    vol::SPACEAVAIL,
    vol::SPACEUSED,
    vol::MINALLOCATION,
    vol::ALLOCATIONCLUMP,
    vol::IOBLOCKSIZE,
    vol::OBJCOUNT,
    vol::FILECOUNT,
    vol::DIRCOUNT,
    vol::MAXOBJCOUNT,
    vol::MOUNTPOINT,
    vol::NAME,
    vol::MOUNTFLAGS,
    vol::MOUNTEDDEVICE,
    vol::ENCODINGSUSED,
    vol::CAPABILITIES,
    vol::UUID,
    vol::MOUNTEXTFLAGS,
    vol::QUOTA_SIZE,
    vol::RESERVED_SIZE,
    vol::ATTRIBUTES,
    vol::FSTYPENAME,
    vol::FSSUBTYPE,
    vol::OWNER,
    vol::INFO,
];
/// Parse packed `attribute_data` according to the *returned* bitmaps.
///
/// `data` is the attribute_data region. When `bitmap_block` is true the
/// first 20 bytes of `data` are the returned-bitmap block itself (single
/// getattrlist calls with `ATTR_CMN_RETURNED_ATTRS`); the cursor starts
/// after it but positions remain absolute within `data`, which is what
/// attrreference offsets are relative to.
///
/// For `getattrlistbulk` entries the bitmaps live in the entry header, so
/// callers pass `bitmap_block = false` and `data` starting at the first
/// payload.
pub(crate) fn parse_attribute_data(
    data: &[u8],
    bits: &GroupBits,
    bitmap_block: bool,
) -> Result<AttrSet> {
    let mut set = AttrSet {
        returned: Some(*bits),
        ..AttrSet::default()
    };

    let start = if bitmap_block {
        if data.len() < 20 {
            return Err(perr("short returned-attrs bitmap block"));
        }
        20usize
    } else {
        0usize
    };
    let mut cur = Cursor::new(data, start);

    // ---- common group ----
    let mut b = bits.common & !cmn::RETURNED_ATTRS;
    while b != 0 {
        let mask = 1u32 << b.trailing_zeros();
        b &= b - 1;
        use cmn as m;
        match mask {
            m::NAME => set.name = Some(cur.attr_ref()?),
            m::DEVID => set.devid = Some(cur.u32()?),
            m::FSID => set.fsid = Some(cur.raw::<8>()?),
            m::OBJTYPE => set.objtype = Some(cur.u32()?),
            m::OBJTAG => set.objtag = Some(cur.u32()?),
            m::OBJID => set.objid = Some(cur.u64()?),
            m::OBJPERMANENTID => set.objpermanentid = Some(cur.u64()?),
            m::PAROBJID => set.parobjid = Some(cur.u64()?),
            m::SCRIPT => set.script = Some(cur.u32()?),
            m::CRTIME => set.crtime = Some(cur.timespec()?),
            m::MODTIME => set.modtime = Some(cur.timespec()?),
            m::CHGTIME => set.chgtime = Some(cur.timespec()?),
            m::ACCTIME => set.acctime = Some(cur.timespec()?),
            m::BKUPTIME => set.bkuptime = Some(cur.timespec()?),
            m::FNDRINFO => set.fndrinfo = Some(cur.raw::<32>()?),
            m::OWNERID => set.owner_id = Some(cur.u32()?),
            m::GRPID => set.group_id = Some(cur.u32()?),
            m::ACCESSMASK => set.access_mask = Some(cur.u32()?),
            m::FLAGS => set.flags = Some(cur.u32()?),
            m::GEN_COUNT => set.gen_count = Some(cur.u32()?),
            m::DOCUMENT_ID => set.document_id = Some(cur.u32()?),
            m::USERACCESS => set.user_access = Some(cur.u32()?),
            m::EXTENDED_SECURITY => set.extended_security = Some(cur.attr_ref()?),
            m::UUID => set.uuid = Some(cur.raw::<16>()?),
            m::GRPUUID => set.grp_uuid = Some(cur.raw::<16>()?),
            m::FILEID => set.fileid = Some(cur.u64()?),
            m::PARENTID => set.parentid = Some(cur.u64()?),
            m::FULLPATH => set.fullpath = Some(cur.attr_ref()?),
            m::ADDEDTIME => set.addtime = Some(cur.timespec()?),
            m::ERROR => set.error = Some(cur.u32()?),
            m::DATA_PROTECT_FLAGS => set.data_protect_flags = Some(cur.u32()?),
            _ => {
                return Err(perr(format!(
                    "returned common attr bit 0x{:08x} has no known payload size",
                    mask
                )));
            }
        }
    }

    // ---- vol group ----
    // The kernel packs vol attributes in the getattrlist(2) man-page order,
    // NOT in bitmap-bit order (verified on macOS 26.4: ATTR_VOL_SPACEUSED is
    // emitted right after SPACEAVAIL, and FSTYPENAME/FSSUBTYPE/OWNER come
    // last). XNU's getvolattrlist_vol_tab uses the same order.
    use vol as m;
    for &bit in VOL_ORDER {
        if bits.vol & bit == 0 {
            continue;
        }
        match bit {
            m::FSTYPE => set.vol_fstype = Some(cur.u32()?),
            m::SIGNATURE => set.vol_signature = Some(cur.u32()?),
            m::SIZE => set.vol_size = Some(cur.u64()?),
            m::SPACEFREE => set.vol_spacefree = Some(cur.u64()?),
            m::SPACEAVAIL => set.vol_spaceavail = Some(cur.u64()?),
            m::SPACEUSED => set.vol_spaceused = Some(cur.u64()?),
            m::MINALLOCATION => set.vol_minallocation = Some(cur.u64()?),
            m::ALLOCATIONCLUMP => set.vol_allocationclump = Some(cur.u64()?),
            m::IOBLOCKSIZE => set.vol_ioblocksize = Some(cur.u32()?),
            m::OBJCOUNT => set.vol_objcount = Some(cur.u32()?),
            m::FILECOUNT => set.vol_filecount = Some(cur.u32()?),
            m::DIRCOUNT => set.vol_dircount = Some(cur.u32()?),
            m::MAXOBJCOUNT => set.vol_maxobjcount = Some(cur.u32()?),
            m::MOUNTPOINT => set.vol_mountpoint = Some(cur.attr_ref()?),
            m::NAME => set.vol_name = Some(cur.attr_ref()?),
            m::MOUNTFLAGS => set.vol_mountflags = Some(cur.u32()?),
            m::MOUNTEDDEVICE => set.vol_mounteddevice = Some(cur.attr_ref()?),
            m::ENCODINGSUSED => set.vol_encodingsused = Some(cur.u64()?),
            m::CAPABILITIES => set.vol_capabilities = Some(cur.caps32()?),
            m::UUID => set.vol_uuid = Some(cur.raw::<16>()?),
            m::MOUNTEXTFLAGS => set.vol_mountextflags = Some(cur.u32()?),
            m::QUOTA_SIZE => set.vol_quota_size = Some(cur.u64()?),
            m::RESERVED_SIZE => set.vol_reserved_size = Some(cur.u64()?),
            m::ATTRIBUTES => set.vol_attributes = Some(cur.attrsets40()?),
            m::FSTYPENAME => set.vol_fstypename = Some(cur.attr_ref()?),
            m::FSSUBTYPE => set.vol_fssubtype = Some(cur.u32()?),
            m::OWNER => set.vol_owner = Some(cur.u32()?),
            m::INFO => {}
            _ => {
                return Err(perr(format!(
                    "returned vol attr bit 0x{:08x} has no known payload size",
                    bit
                )));
            }
        }
    }
    // Any returned vol bit outside VOL_ORDER is an unknown attribute we
    // cannot size — fail loudly rather than misparse.
    let known: u32 = VOL_ORDER.iter().fold(0u32, |a, &b| a | b);
    if bits.vol & !known != 0 {
        return Err(perr(format!(
            "returned vol attr bits 0x{:08x} not in known order table",
            bits.vol & !known
        )));
    }

    // ---- dir group ----
    let mut b = bits.dir;
    while b != 0 {
        let mask = 1u32 << b.trailing_zeros();
        b &= b - 1;
        use dir as m;
        match mask {
            m::LINKCOUNT => set.dir_linkcount = Some(cur.u32()?),
            m::ENTRYCOUNT => set.dir_entrycount = Some(cur.u32()?),
            m::MOUNTSTATUS => set.dir_mountstatus = Some(cur.u32()?),
            m::ALLOCSIZE => set.dir_allocsize = Some(cur.u64()?),
            m::IOBLOCKSIZE => set.dir_ioblocksize = Some(cur.u32()?),
            m::DATALENGTH => set.dir_datalength = Some(cur.u64()?),
            _ => {
                return Err(perr(format!(
                    "returned dir attr bit 0x{:08x} has no known payload size",
                    mask
                )));
            }
        }
    }

    // ---- file group ----
    let mut b = bits.file;
    while b != 0 {
        let mask = 1u32 << b.trailing_zeros();
        b &= b - 1;
        use file as m;
        match mask {
            m::LINKCOUNT => set.file_linkcount = Some(cur.u32()?),
            m::TOTALSIZE => set.file_totalsize = Some(cur.u64()?),
            m::ALLOCSIZE => set.file_allocsize = Some(cur.u64()?),
            m::IOBLOCKSIZE => set.file_ioblocksize = Some(cur.u32()?),
            m::DEVTYPE => set.file_devtype = Some(cur.u32()?),
            m::FORKCOUNT => set.file_forkcount = Some(cur.u32()?),
            m::FORKLIST => set.file_forklist = Some(cur.attr_ref()?),
            m::DATALENGTH => set.file_datalength = Some(cur.u64()?),
            m::DATAALLOCSIZE => set.file_dataallocsize = Some(cur.u64()?),
            m::RSRCLENGTH => set.file_rsrclength = Some(cur.u64()?),
            m::RSRCALLOCSIZE => set.file_rsrcallocsize = Some(cur.u64()?),
            _ => {
                return Err(perr(format!(
                    "returned file attr bit 0x{:08x} has no known payload size",
                    mask
                )));
            }
        }
    }

    // ---- fork group ----
    let mut b = bits.fork;
    while b != 0 {
        let mask = 1u32 << b.trailing_zeros();
        b &= b - 1;
        use cmnext as m;
        match mask {
            m::RELPATH => set.cmnext_relpath = Some(cur.attr_ref()?),
            m::PRIVATESIZE => set.privatesize = Some(cur.u64()?),
            m::LINKID => set.linkid = Some(cur.u64()?),
            m::NOFIRMLINKPATH => set.nofirmlinkpath = Some(cur.attr_ref()?),
            m::REALDEVID => set.realdevid = Some(cur.u32()?),
            m::REALFSID => set.realfsid = Some(cur.raw::<8>()?),
            m::CLONEID => set.cloneid = Some(cur.u64()?),
            m::EXT_FLAGS => set.ext_flags = Some(cur.u64()?),
            m::RECURSIVE_GENCOUNT => set.recursive_gencount = Some(cur.u64()?),
            m::ATTRIBUTION_TAG => set.attribution_tag = Some(cur.u64()?),
            m::CLONE_REFCNT => set.clone_refcnt = Some(cur.u32()?),
            _ => {
                return Err(perr(format!(
                    "returned fork attr bit 0x{:08x} has no known payload size",
                    mask
                )));
            }
        }
    }

    // Trailing bytes must be zero padding or attrreference blob data
    // (the kernel appends referenced bytes after the inline payload).
    if cur.pos < data.len() {
        let mut refs = cur.refs.clone();
        refs.sort_unstable();
        let mut bad = 0usize;
        for (i, &b) in data[cur.pos..].iter().enumerate() {
            if b == 0 {
                continue;
            }
            let abs = cur.pos + i;
            if refs.iter().any(|&(s, e)| abs >= s && abs < e) {
                continue;
            }
            bad += 1;
        }
        if bad > 0 {
            return Err(perr(format!(
                "{} non-zero trailing bytes after last attribute",
                bad
            )));
        }
    }

    Ok(set)
}

// ---------------------------------------------------------------------------
// repr(C) attrlist + FFI wrappers
// ---------------------------------------------------------------------------

/// `struct attrlist` from sys/attr.h — 24 bytes.
#[repr(C)]
pub(crate) struct AttrListRaw {
    bitmapcount: u16,
    reserved: u16,
    commonattr: u32,
    volattr: u32,
    dirattr: u32,
    fileattr: u32,
    forkattr: u32,
}

impl AttrListRaw {
    fn new(spec: &AttrSpec) -> Self {
        Self {
            bitmapcount: 5,
            reserved: 0,
            commonattr: spec.common,
            volattr: spec.vol,
            dirattr: spec.dir,
            fileattr: spec.file,
            forkattr: spec.fork,
        }
    }
}

fn path_cstr(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(MacOsError::Nul)
}

fn osstr_cstr(s: &std::ffi::OsStr) -> Result<CString> {
    CString::new(s.as_bytes()).map_err(MacOsError::Nul)
}

/// Debug helper: raw getattrlist buffer (record_len + attribute_data) for
/// parser development. Not part of the stable API.
#[doc(hidden)]
pub fn debug_getattrlist_raw(path: &Path, spec: &AttrSpec, options: u32) -> Result<Vec<u8>> {
    let mut s = *spec;
    s.common |= cmn::RETURNED_ATTRS;
    let al = AttrListRaw::new(&s);
    let c = path_cstr(path)?;
    let mut buf = vec![0u8; CALL_BUF_SIZE];
    let ret = unsafe {
        libc::getattrlist(
            c.as_ptr(),
            &al as *const AttrListRaw as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            options,
        )
    };
    if ret < 0 {
        return Err(last_errno("getattrlist"));
    }
    let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    buf.truncate(len.max(4));
    Ok(buf)
}

/// Parse one getattrlist-family record: `[u32 record_len][attribute_data]`
/// where attribute_data begins with the 20-byte returned-bitmap block
/// (our wrappers always request `ATTR_CMN_RETURNED_ATTRS`).
fn parse_record(buf: &[u8]) -> Result<AttrSet> {
    if buf.len() < 4 {
        return Err(perr("record shorter than length prefix"));
    }
    let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    if len < 4 || len > buf.len() {
        return Err(perr(format!(
            "bad record_len {} (buffer {})",
            len,
            buf.len()
        )));
    }
    let data = &buf[4..len];
    if data.len() < 20 {
        return Err(perr("record too small for returned-attrs block"));
    }
    let rd = |i: usize| u32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
    let bits = GroupBits {
        common: rd(0),
        vol: rd(1),
        dir: rd(2),
        file: rd(3),
        fork: rd(4),
    };
    parse_attribute_data(data, &bits, true)
}

/// Run a getattrlist-family call with automatic `RETURNED_ATTRS` and
/// ERANGE buffer growth. `call` performs the unsafe FFI and returns the
/// raw libc result.
fn run_with_buf<F>(mut call: F) -> Result<AttrSet>
where
    F: FnMut(&mut [u8]) -> i32,
{
    let mut cap = CALL_BUF_SIZE;
    loop {
        let mut buf = vec![0u8; cap];
        let ret = call(&mut buf);
        if ret < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            if errno == libc::ERANGE && cap < (1 << 20) {
                cap *= 4;
                continue;
            }
            return Err(last_errno("getattrlist"));
        }
        return parse_record(&buf);
    }
}

/// `getattrlist(path, attrList, buf, size, options)` — stat-like attrs for
/// a path (follows symlinks; pass `fsopt::NOFOLLOW` to lstat-equivalent).
pub fn getattrlist(path: &Path, spec: &AttrSpec, options: u32) -> Result<AttrSet> {
    let mut s = *spec;
    s.common |= cmn::RETURNED_ATTRS;
    let al = AttrListRaw::new(&s);
    let c = path_cstr(path)?;
    run_with_buf(|buf| unsafe {
        libc::getattrlist(
            c.as_ptr(),
            &al as *const AttrListRaw as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            options,
        )
    })
}

/// `fgetattrlist(fd, ...)` — attrs for an already-open descriptor.
pub fn fgetattrlist(fd: RawFd, spec: &AttrSpec, options: u32) -> Result<AttrSet> {
    let mut s = *spec;
    s.common |= cmn::RETURNED_ATTRS;
    let al = AttrListRaw::new(&s);
    run_with_buf(|buf| unsafe {
        libc::fgetattrlist(
            fd,
            &al as *const AttrListRaw as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            options,
        )
    })
}

/// `getattrlistat(dirfd, name, ...)` — attrs for `name` relative to `dirfd`.
/// `name` is a single path component or relative path; it is NOT resolved
/// against the process cwd. Pass `fsopt::NOFOLLOW` for lstat semantics.
pub fn getattrlistat(
    dirfd: RawFd,
    name: &std::ffi::OsStr,
    spec: &AttrSpec,
    options: u32,
) -> Result<AttrSet> {
    let mut s = *spec;
    s.common |= cmn::RETURNED_ATTRS;
    let al = AttrListRaw::new(&s);
    let c = osstr_cstr(name)?;
    run_with_buf(|buf| unsafe {
        libc::getattrlistat(
            dirfd,
            c.as_ptr(),
            &al as *const AttrListRaw as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            options as libc::c_ulong,
        )
    })
}

// ---------------------------------------------------------------------------
// getattrlistbulk support (used by bulk.rs)
// ---------------------------------------------------------------------------

/// Thin wrapper over `getattrlistbulk`. Returns the number of directory
/// entries written into `buf` (0 = end of directory). Retries on EINTR.
/// `spec` must include `ATTR_CMN_NAME | ATTR_CMN_RETURNED_ATTRS`
/// (`attrs::BULK_REQUIRED`); the wrapper does not add them for you so
/// callers control the attribute set.
pub(crate) fn getattrlistbulk(
    dirfd: RawFd,
    spec: &AttrSpec,
    buf: &mut [u8],
    options: u64,
) -> Result<i32> {
    let al = AttrListRaw::new(spec);
    loop {
        let ret = unsafe {
            libc::getattrlistbulk(
                dirfd,
                &al as *const AttrListRaw as *mut libc::c_void,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                options,
            )
        };
        if ret >= 0 {
            return Ok(ret);
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EINTR {
            continue;
        }
        if errno == libc::ENOTSUP || errno == libc::EINVAL {
            return Err(MacOsError::Unsupported("getattrlistbulk"));
        }
        return Err(last_errno("getattrlistbulk"));
    }
}

/// Parse `count` getattrlistbulk entries from `buf`.
///
/// Entry layout (verified): `[u32 entry_len][attribute_set bitmaps 20B]
/// [attribute_data entry_len-24]`. `entry_len` includes its own u32.
pub(crate) fn parse_bulk_entries(buf: &[u8], count: i32) -> Result<Vec<AttrSet>> {
    let mut out = Vec::with_capacity(count.max(0) as usize);
    let mut pos = 0usize;
    for _ in 0..count {
        if pos + 24 > buf.len() {
            return Err(perr("bulk entry header out of bounds"));
        }
        let entry_len = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        if entry_len < 24 || pos + entry_len > buf.len() {
            return Err(perr(format!(
                "bad bulk entry_len {} at offset {} (buf {})",
                entry_len,
                pos,
                buf.len()
            )));
        }
        let bits = GroupBits {
            common: u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().unwrap()),
            vol: u32::from_le_bytes(buf[pos + 8..pos + 12].try_into().unwrap()),
            dir: u32::from_le_bytes(buf[pos + 12..pos + 16].try_into().unwrap()),
            file: u32::from_le_bytes(buf[pos + 16..pos + 20].try_into().unwrap()),
            fork: u32::from_le_bytes(buf[pos + 20..pos + 24].try_into().unwrap()),
        };
        let data = &buf[pos + 24..pos + entry_len];
        out.push(parse_attribute_data(data, &bits, false)?);
        pos += entry_len;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests — synthetic record/buffer parsing (bead 158: FFI marshaling
// round-trips that catch parser bugs without live hardware)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn w32(b: &mut Vec<u8>, v: u32) {
        b.extend_from_slice(&v.to_le_bytes());
    }
    fn w64(b: &mut Vec<u8>, v: u64) {
        b.extend_from_slice(&v.to_le_bytes());
    }
    fn wi64(b: &mut Vec<u8>, v: i64) {
        b.extend_from_slice(&v.to_le_bytes());
    }

    /// One getattrlistbulk entry: `[u32 entry_len][5×u32 bitmaps][data]`.
    fn bulk_entry(common: u32, vol: u32, dir: u32, file: u32, fork: u32, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        w32(&mut b, (24 + data.len()) as u32);
        for g in [common, vol, dir, file, fork] {
            w32(&mut b, g);
        }
        b.extend_from_slice(data);
        b
    }

    #[test]
    fn attrlist_raw_is_24_bytes() {
        // struct attrlist = u16 + u16 + 5×u32 (sys/attr.h)
        assert_eq!(std::mem::size_of::<AttrListRaw>(), 24);
        assert_eq!(std::mem::align_of::<AttrListRaw>(), 4);
    }

    #[test]
    fn bulk_entry_file_with_name_objtype_modtime_flags() {
        // data layout: NAME attrref(8) | OBJTYPE u32 | MODTIME ts(16) |
        //              FLAGS u32 | "foo.txt\0" blob
        let mut data = Vec::new();
        w32(&mut data, 32); // attr_dataoffset: field@0 → blob@32
        w32(&mut data, 7); // attr_length incl NUL
        w32(&mut data, 1); // VREG
        wi64(&mut data, 1_700_000_000); // modtime.sec
        wi64(&mut data, 123); // modtime.nsec
        w32(&mut data, 0x20); // UF_COMPRESSED
        data.extend_from_slice(b"foo.txt\0");

        let common = cmn::NAME | cmn::OBJTYPE | cmn::MODTIME | cmn::FLAGS | cmn::RETURNED_ATTRS;
        let buf = bulk_entry(common, 0, 0, 0, 0, &data);
        let sets = parse_bulk_entries(&buf, 1).expect("parse");
        assert_eq!(sets.len(), 1);
        let s = &sets[0];
        assert_eq!(s.name_str().as_deref(), Some("foo.txt"));
        assert_eq!(s.objtype, Some(1));
        assert_eq!(s.modtime.map(|t| t.sec), Some(1_700_000_000));
        assert_eq!(s.modtime.map(|t| t.nsec), Some(123));
        assert_eq!(s.flags, Some(0x20));
        let rb = s.returned.expect("returned bitmaps");
        assert_eq!(rb.common & cmn::RETURNED_ATTRS, cmn::RETURNED_ATTRS);
    }

    #[test]
    fn bulk_entries_two_records_in_one_buffer() {
        // entry A: NAME only → "a.bin\0"; entry B: NAME only → "b.bin\0"
        let mut da = Vec::new();
        w32(&mut da, 8);
        w32(&mut da, 6); // ref → blob@8 len 6
        da.extend_from_slice(b"a.bin\0");
        let mut db = Vec::new();
        w32(&mut db, 8);
        w32(&mut db, 6);
        db.extend_from_slice(b"b.bin\0");

        let mut buf = bulk_entry(cmn::NAME, 0, 0, 0, 0, &da);
        buf.extend_from_slice(&bulk_entry(cmn::NAME, 0, 0, 0, 0, &db));
        let sets = parse_bulk_entries(&buf, 2).expect("parse 2");
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].name_str().as_deref(), Some("a.bin"));
        assert_eq!(sets[1].name_str().as_deref(), Some("b.bin"));
    }

    #[test]
    fn bulk_entry_vol_sparse_bits_follow_vol_order() {
        // VOL_ORDER emits FSTYPE first, SPACEUSED after SPACEAVAIL —
        // with only {FSTYPE, SPACEUSED} set the payload is u32 then u64.
        let mut data = Vec::new();
        w32(&mut data, 0x1a66_0001); // pretend fstype
        w64(&mut data, 0xDEAD_BEEF); // spaceused
        let buf = bulk_entry(0, vol::FSTYPE | vol::SPACEUSED, 0, 0, 0, &data);
        let sets = parse_bulk_entries(&buf, 1).expect("parse");
        assert_eq!(sets[0].vol_fstype, Some(0x1a66_0001));
        assert_eq!(sets[0].vol_spaceused, Some(0xDEAD_BEEF));
    }

    #[test]
    fn bulk_entry_rejects_bad_length_and_oob() {
        // entry_len < 24
        let mut bad = Vec::new();
        w32(&mut bad, 10);
        bad.extend_from_slice(&[0u8; 20]);
        assert!(parse_bulk_entries(&bad, 1).is_err());

        // entry_len claims more than buffer holds
        let mut over = Vec::new();
        w32(&mut over, 100);
        over.extend_from_slice(&[0u8; 20]);
        over.extend_from_slice(&[0u8; 10]); // only 34 < 100
        assert!(parse_bulk_entries(&over, 1).is_err());

        // header truncated mid-bitmap
        let mut trunc = Vec::new();
        w32(&mut trunc, 24);
        trunc.extend_from_slice(&[0u8; 10]); // only 14 bytes total
        assert!(parse_bulk_entries(&trunc, 1).is_err());
    }

    #[test]
    fn bulk_entry_attrref_out_of_bounds_is_parse_error() {
        // NAME attrref points past end of data
        let mut data = Vec::new();
        w32(&mut data, 8);
        w32(&mut data, 0xFFFF_FFFF); // absurd length
        let buf = bulk_entry(cmn::NAME, 0, 0, 0, 0, &data);
        assert!(parse_bulk_entries(&buf, 1).is_err());
    }

    #[test]
    fn bulk_entry_trailing_garbage_not_in_attrref_rejected() {
        // NAME blob covers pos 8..14; append non-zero junk after it that
        // no attrreference covers → Parse error (kernel-contract check).
        let mut data = Vec::new();
        w32(&mut data, 8);
        w32(&mut data, 6);
        data.extend_from_slice(b"a.bin\0");
        data.extend_from_slice(b"JUNK"); // 4 non-zero uncovered bytes
        let buf = bulk_entry(cmn::NAME, 0, 0, 0, 0, &data);
        assert!(parse_bulk_entries(&buf, 1).is_err());
    }

    #[test]
    fn bulk_entry_zero_trailing_padding_ok() {
        // same as above but padding is zero → accepted (kernel pads records)
        let mut data = Vec::new();
        w32(&mut data, 8);
        w32(&mut data, 6);
        data.extend_from_slice(b"a.bin\0");
        data.extend_from_slice(&[0u8; 8]);
        let buf = bulk_entry(cmn::NAME, 0, 0, 0, 0, &data);
        let sets = parse_bulk_entries(&buf, 1).expect("parse");
        assert_eq!(sets[0].name_str().as_deref(), Some("a.bin"));
    }

    #[test]
    fn bulk_entry_file_sizes_and_linkid() {
        // common=OBJID, file=ALLOCSIZE|DATALENGTH, fork=LINKID
        let mut data = Vec::new();
        w64(&mut data, 0x1234_5678_9ABC_DEF0); // OBJID
        w64(&mut data, 4096); // ALLOCSIZE
        w64(&mut data, 100); // DATALENGTH
        w64(&mut data, 0x5555_6666); // LINKID
        let buf = bulk_entry(
            cmn::OBJID,
            0,
            0,
            file::ALLOCSIZE | file::DATALENGTH,
            cmnext::LINKID,
            &data,
        );
        let sets = parse_bulk_entries(&buf, 1).expect("parse");
        let s = &sets[0];
        assert_eq!(s.objid, Some(0x1234_5678_9ABC_DEF0));
        assert_eq!(s.file_allocsize, Some(4096));
        assert_eq!(s.file_datalength, Some(100));
        assert_eq!(s.linkid, Some(0x5555_6666));
    }

    #[test]
    fn bulk_entry_unknown_returned_bit_fails_loudly() {
        // An attr bit with no known payload size must error, not misparse.
        // The dir group defines only bits 0..=5 — bit 6 is unassigned.
        let mut data = Vec::new();
        w32(&mut data, 1); // arbitrary payload for the unknown attr
        let buf = bulk_entry(0, 0, 1 << 6, 0, 0, &data);
        assert!(parse_bulk_entries(&buf, 1).is_err());
    }

    #[test]
    fn record_parser_roundtrip_via_parse_attribute_data() {
        // Direct exercise of the shared attribute_data parser with the
        // bitmap-block variant (bitmap_block=true), as getattrlist uses.
        let mut data = Vec::new();
        // 20-byte returned-bitmap block: common = FLAGS only
        for _ in 0..5 {
            w32(&mut data, 0);
        }
        data[0..4].copy_from_slice(&cmn::FLAGS.to_le_bytes());
        w32(&mut data, 0x8000_0004); // SF_NOUNLINK | SF_IMMUTABLE-ish bits
        let bits = GroupBits {
            common: cmn::FLAGS,
            vol: 0,
            dir: 0,
            file: 0,
            fork: 0,
        };
        let set = parse_attribute_data(&data, &bits, true).expect("parse");
        assert_eq!(set.flags, Some(0x8000_0004));
    }
}
