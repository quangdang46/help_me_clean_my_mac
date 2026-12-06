//! Process evidence — the ONLY module touching `proc_pidinfo`/`sysctl`
//! process-inspection FFI (spec §5.3, §6.1 "Process table" / "Same-uid deep").
//!
//! # Evidence model
//!
//! * `proc_list_all()` — `sysctl(KERN_PROC_ALL)` enumeration. Cross-uid this
//!   yields pid/ppid/uid/comm only (kernel flavors `PROC_PIDT_SHORTBSDINFO`,
//!   `PROC_PIDUNIQIDENTIFIERINFO`, `PROC_PIDPATHINFO`, `PROC_PIDCOALITIONINFO`,
//!   `PROC_PIDPLATFORMINFO` are the only ones that skip the same-user check —
//!   verified against xnu `bsd/kern/proc_info.c` `proc_security_policy`).
//! * `scan_processes()` — same-uid deep sweep: `PROC_PIDLISTFDS` +
//!   `proc_pidfdinfo(PROC_PIDFDVNODEPATHINFO)` per vnode fd +
//!   `PROC_PIDVNODEPATHINFO` (cwd/root) + `PROC_PIDPATHINFO` (exe) +
//!   `PROC_PIDREGIONPATHINFO2` walk for memory-mapped files.
//!
//! # Coverage honesty (spec §5.1/§16, SI-6)
//!
//! `pids_denied` is NEVER a silent skip: every process whose fd/region
//! evidence we cannot obtain — other uids, root daemons, SIP/hardened
//! same-uid processes that answer EPERM — is counted. `pids_gone` counts
//! ESRCH (process exited mid-scan; TOCTOU, skip-not-error per §16).
//! `fd_sweep_completed`/`region_sweep_completed` go false on any truncation
//! or per-pid failure so upper layers can cap the tier at UNCERTAIN.
//!
//! # Safety invariants
//!
//! * All `unsafe` blocks are thin wrappers over `libc` calls; every C struct
//!   we hand to the kernel is `#[repr(C)]` and size-asserted against values
//!   measured from the macOS SDK (`sys/proc_info.h`, `sys/sysctl.h`).
//! * Buffers passed to `proc_pidinfo`/`proc_pidfdinfo`/`sysctl` are live for
//!   the duration of the call; the kernel only writes, never retains.
//! * `pids` are `pid_t` values; a stale pid resolves to ESRCH, never UB.

use std::collections::HashSet;
use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use crate::error::{last_errno, MacOsError, Result};

// ---------------------------------------------------------------------------
// Constants (xnu bsd/sys/proc_info.h + proc_info_private.h — private flavors
// are not in the public SDK or the libc crate, values verified against
// apple-oss-distributions/xnu `proc_info_private.h`).
// ---------------------------------------------------------------------------

/// `PROC_PIDFDVNODEPATHINFO` — `proc_pidfdinfo` flavor: fd -> vnode+path.
const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;
/// `PROC_PIDREGIONPATHINFO2` — `proc_pidinfo` flavor: region at `arg` ->
/// vnode-backed region info + path. Iterating `arg = prev.pri_address +
/// prev.pri_size` walks forward to the NEXT vnode-backed region because the
/// kernel (`fill_procregioninfo_onlymappedvnodes`, osfmk/vm/bsd_vm.c)
/// resumes the map-entry scan at the entry following `arg` and skips
/// non-vnode regions internally. `EINVAL` = no more vnode regions.
const PROC_PIDREGIONPATHINFO2: libc::c_int = 22;
/// `PROC_PIDPATHINFO` — `proc_pidinfo` flavor: executable path string.
/// Cross-uid allowed (one of the few NO_CHECK_SAME_USER flavors).
/// libc only exports `PROC_PIDPATHINFO_MAXSIZE`, not the flavor itself.
const PROC_PIDPATHINFO: libc::c_int = 11;
/// `MAXPATHLEN` (libc exposes it as c_int; keep a usize alias).
const MAX_PATH_BYTES: usize = 1024;

// ---------------------------------------------------------------------------
// Raw C layouts — byte-exact mirrors of the SDK headers, size-asserted below.
// ---------------------------------------------------------------------------

/// `struct proc_fileinfo` (sys/proc_info.h). 24 bytes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcFileInfoRaw {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: i64, // off_t
    fi_type: i32,
    fi_guardflags: u32,
}

/// `struct vnode_info_path` flattened: `vip_path` is `char[MAXPATHLEN]`
/// (libc models it as `[[c_char;32];32]` — same layout, harder to read).
#[repr(C)]
struct VnodeInfoPathRaw {
    vip_vi: libc::vnode_info,
    vip_path: [libc::c_char; MAX_PATH_BYTES],
}

/// `struct vnode_fdinfowithpath` — result of PROC_PIDFDVNODEPATHINFO.
/// 24 + 1176 = 1200 bytes, `pvip` at offset 24.
#[repr(C)]
struct VnodeFdInfoWithPathRaw {
    pfi: ProcFileInfoRaw,
    pvip: VnodeInfoPathRaw,
}

/// `struct proc_regioninfo` — first half of `proc_regionwithpathinfo`.
/// 96 bytes; `pri_address` @ 80, `pri_size` @ 88.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcRegionInfoRaw {
    pri_protection: u32,
    pri_max_protection: u32,
    pri_inheritance: u32,
    pri_flags: u32,
    pri_offset: u64,
    pri_behavior: u32,
    pri_user_wired_count: u32,
    pri_user_tag: u32,
    pri_pages_resident: u32,
    pri_pages_shared_now_private: u32,
    pri_pages_swapped_out: u32,
    pri_pages_dirtied: u32,
    pri_ref_count: u32,
    pri_shadow_depth: u32,
    pri_share_mode: u32,
    pri_private_pages_resident: u32,
    pri_shared_pages_resident: u32,
    pri_obj_id: u32,
    pri_depth: u32,
    pri_address: u64,
    pri_size: u64,
}

/// `struct proc_regionwithpathinfo` — result of PROC_PIDREGIONPATHINFO2.
/// 96 + 1176 = 1272 bytes, `prp_vip` at offset 96.
#[repr(C)]
struct ProcRegionWithPathInfoRaw {
    prp_prinfo: ProcRegionInfoRaw,
    prp_vip: VnodeInfoPathRaw,
}

// --- kinfo_proc mirror (sys/sysctl.h + sys/proc.h) -------------------------
// Field offsets verified against the macOS SDK with offsetof(); total size
// 648 bytes (extern_proc 296 + eproc 352). Only the fields HMCM reads are
// named semantically; the rest exist solely to preserve layout.

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TimevalRaw {
    tv_sec: i64,
    tv_usec: i32,
    _pad: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ItimervalRaw {
    it_interval: TimevalRaw,
    it_value: TimevalRaw,
}

/// `struct extern_proc` — 296 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
struct ExternProcRaw {
    // union { {p_forw,p_back}, p_starttime } — 16 bytes.
    p_start_sec: i64,
    p_start_usec: i32,
    _p_un_pad: i32,
    p_vmspace: *mut libc::c_void, // 16
    p_sigacts: *mut libc::c_void, // 24
    p_flag: i32,                  // 32
    p_stat: u8,                   // 36  (S* process status; SZOMB=5)
    _pad_stat: [u8; 3],
    p_pid: i32,                     // 40
    p_oppid: i32,                   // 44
    p_dupfd: i32,                   // 48
    _pad_dupfd: u32,                // 52
    user_stack: *mut libc::c_void,  // 56
    exit_thread: *mut libc::c_void, // 64
    p_debugger: i32,                // 72
    sigwait: i32,                   // 76  (boolean_t == int32)
    p_estcpu: u32,                  // 80
    p_cpticks: i32,                 // 84
    p_pctcpu: i32,                  // 88  (fixpt_t == int32)
    _pad_pctcpu: u32,               // 92
    p_wchan: *mut libc::c_void,     // 96
    p_wmesg: *mut libc::c_char,     // 104
    p_swtime: u32,                  // 112
    p_slptime: u32,                 // 116
    p_realtimer: ItimervalRaw,      // 120 (32)
    p_rtime: TimevalRaw,            // 152 (16)
    p_uticks: u64,                  // 168
    p_sticks: u64,                  // 176
    p_iticks: u64,                  // 184
    p_traceflag: i32,               // 192
    _pad_trace: u32,                // 196
    p_tracep: *mut libc::c_void,    // 200
    p_siglist: i32,                 // 208
    _pad_siglist: u32,              // 212
    p_textvp: *mut libc::c_void,    // 216
    p_holdcnt: i32,                 // 224
    p_sigmask: u32,                 // 228 (sigset_t == u32)
    p_sigignore: u32,               // 232
    p_sigcatch: u32,                // 236
    p_priority: u8,                 // 240
    p_usrpri: u8,                   // 241
    p_nice: i8,                     // 242
    p_comm: [libc::c_char; 17],     // 243 (MAXCOMLEN+1)
    _pad_comm: [u8; 4],             // -> 264
    p_pgrp: *mut libc::c_void,      // 264
    p_addr: *mut libc::c_void,      // 272
    p_xstat: u16,                   // 280
    p_acflag: u16,                  // 282
    _pad_xstat: u32,                // 284
    p_ru: *mut libc::c_void,        // 288 -> 296
}

/// `struct _pcred` — 104 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
struct PCredRaw {
    pc_lock: [u8; 72],
    pc_ucred: *mut libc::c_void,
    p_ruid: u32,
    p_svuid: u32,
    p_rgid: u32,
    p_svgid: u32,
    p_refcnt: i32,
    _pad: u32,
}

/// `struct _ucred` — 76 bytes (NGROUPS=16).
#[repr(C)]
#[derive(Clone, Copy)]
struct UCredRaw {
    cr_ref: i32,
    cr_uid: u32,
    cr_ngroups: i16,
    _pad_ngroups: u16,
    cr_groups: [u32; 16],
}

/// `struct vmspace` — 64 bytes (opaque to userland; dummy fields).
#[repr(C)]
#[derive(Clone, Copy)]
struct VmspaceRaw {
    dummy: i32,
    _pad0: u32,
    dummy2: *mut libc::c_void,
    dummy3: [i32; 5],
    _pad1: u32,
    dummy4: [*mut libc::c_void; 3],
}

/// Anonymous `struct eproc` inside `struct kinfo_proc` — 352 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
struct EprocRaw {
    e_paddr: *mut libc::c_void,  // +0
    e_sess: *mut libc::c_void,   // +8
    e_pcred: PCredRaw,           // +16 (104)
    e_ucred: UCredRaw,           // +120 (76)
    _pad_ucred: u32,             // -> 200
    e_vm: VmspaceRaw,            // +200 (64) -> 264
    e_ppid: i32,                 // +264
    e_pgid: i32,                 // +268
    e_jobc: i16,                 // +272
    _pad_jobc: u16,              // -> 276
    e_tdev: i32,                 // +276 (dev_t == i32)
    e_tpgid: i32,                // +280
    _pad_tpgid: u32,             // -> 288
    e_tsess: *mut libc::c_void,  // +288
    e_wmesg: [libc::c_char; 8],  // +296
    e_xsize: i32,                // +304 (segsz_t == i32)
    e_xrssize: i16,              // +308
    e_xccount: i16,              // +310
    e_xswrss: i16,               // +312
    _pad_x: i16,                 // -> 316
    e_flag: i32,                 // +316
    e_login: [libc::c_char; 12], // +320 -> 332
    e_spare: [i32; 4],           // +332 -> 348
    _pad_end: u32,               // -> 352
}

/// `struct kinfo_proc` — 648 bytes total.
#[repr(C)]
#[derive(Clone, Copy)]
struct KinfoProcRaw {
    kp_proc: ExternProcRaw, // 296
    kp_eproc: EprocRaw,     // 352
}

// Layout assertions — values measured from the macOS SDK on this machine.
const _: () = {
    assert!(std::mem::size_of::<ProcFileInfoRaw>() == 24);
    assert!(std::mem::size_of::<VnodeInfoPathRaw>() == 1176);
    assert!(std::mem::size_of::<VnodeFdInfoWithPathRaw>() == 1200);
    assert!(std::mem::size_of::<ProcRegionInfoRaw>() == 96);
    assert!(std::mem::size_of::<ProcRegionWithPathInfoRaw>() == 1272);
    assert!(std::mem::size_of::<TimevalRaw>() == 16);
    assert!(std::mem::size_of::<ItimervalRaw>() == 32);
    assert!(std::mem::size_of::<PCredRaw>() == 104);
    assert!(std::mem::size_of::<UCredRaw>() == 76);
    assert!(std::mem::size_of::<VmspaceRaw>() == 64);
    assert!(std::mem::size_of::<ExternProcRaw>() == 296);
    assert!(std::mem::size_of::<EprocRaw>() == 352);
    assert!(std::mem::size_of::<KinfoProcRaw>() == 648);
};

// Field-offset spot checks (offsetof values from the SDK, measured via
// offsetof(3) on this machine's macOS SDK).
const _: () = {
    // extern_proc: p_pid @ 40, p_stat @ 36, p_comm @ 243.
    assert!(std::mem::offset_of!(ExternProcRaw, p_pid) == 40);
    assert!(std::mem::offset_of!(ExternProcRaw, p_stat) == 36);
    assert!(std::mem::offset_of!(ExternProcRaw, p_comm) == 243);
    // kinfo_proc: e_ppid @ 560, e_ucred.cr_uid @ 420.
    assert!(std::mem::offset_of!(KinfoProcRaw, kp_eproc.e_ppid) == 560);
    assert!(std::mem::offset_of!(KinfoProcRaw, kp_eproc.e_ucred.cr_uid) == 420);
};

// ---------------------------------------------------------------------------
// Plain-Rust public types (no libc types cross this boundary).
// ---------------------------------------------------------------------------

/// One row of the process table — the only fields available cross-uid
/// (spec §6.1: pid/ppid/uid/comm).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub comm: String,
}

/// Result of `sysctl(KERN_PROC_ALL)` + per-pid `PROC_PIDT_SHORTBSDINFO`.
#[derive(Debug, Default)]
pub struct ProcTable {
    /// Successfully resolved processes (zombies and pid 0 excluded).
    pub procs: Vec<ProcInfo>,
    /// Total non-zombie, non-kernel_task rows the kernel reported.
    pub pids_seen: u32,
    /// Processes whose `PROC_PIDT_SHORTBSDINFO` was denied (EPERM) —
    /// coverage loss, NEVER silently skipped (spec §16 "other-user/root
    /// file use → pids_denied coverage → no SAFE").
    pub pids_denied: u32,
    /// PIDs that vanished between enumeration and query (ESRCH) — TOCTOU,
    /// skip-not-error.
    pub pids_gone: u32,
}

/// Per-fd evidence: an open vnode-backed descriptor and its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdEvidence {
    pub fd: i32,
    pub path: PathBuf,
}

/// A vnode-backed memory region (mmap'd file) discovered by the
/// `PROC_PIDREGIONPATHINFO2` walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedRegion {
    pub addr: u64,
    pub size: u64,
    pub path: PathBuf,
}

/// Deep evidence collected for ONE same-uid process.
#[derive(Debug, Default)]
pub struct ProcEvidence {
    pub proc: ProcInfo,
    /// cwd from `PROC_PIDVNODEPATHINFO` (`pvi_cdir`).
    pub cwd: Option<PathBuf>,
    /// process root dir from `PROC_PIDVNODEPATHINFO` (`pvi_rdir`).
    pub root_dir: Option<PathBuf>,
    /// executable path from `PROC_PIDPATHINFO` (cross-uid allowed).
    pub exe_path: Option<PathBuf>,
    /// `pbi_start_tvsec/usec` from `PROC_PIDTBSDINFO` — PID-reuse-safe
    /// identity component (spec §5.3); 0 when unavailable.
    pub start_sec: u64,
    pub start_usec: u64,
    /// Open vnode fds -> paths (`PROC_PIDLISTFDS`+`FDVNODEPATHINFO`).
    pub fd_paths: Vec<FdEvidence>,
    /// Memory-mapped files (`PROC_PIDREGIONPATHINFO2` walk).
    pub mapped_regions: Vec<MappedRegion>,
    /// True when `max_fds` truncated the fd list — coverage incomplete.
    pub fds_truncated: bool,
    /// True when `max_regions` truncated the region walk.
    pub regions_truncated: bool,
    /// `fd_paths` fully populated for this pid (no listfds error).
    pub fd_sweep_completed: bool,
    /// `mapped_regions` walk ran to kernel-reported end (no cap/error).
    pub region_sweep_completed: bool,
    /// Some same-uid flavor answered EPERM (SIP/hardened) — coverage loss.
    pub denied: bool,
}

/// Shallow record for a process we may NOT deep-scan (other uid / root).
/// Only cross-uid-allowed flavors were queried.
#[derive(Debug, Clone)]
pub struct ShallowProc {
    pub proc: ProcInfo,
    /// `PROC_PIDPATHINFO` exe path — allowed cross-uid by the kernel.
    pub exe_path: Option<PathBuf>,
}

/// Aggregate coverage for one sweep — mirrors spec §5.1 `Coverage` fields.
#[derive(Debug, Default)]
pub struct ScanCoverage {
    pub pids_seen: u32,
    /// Other-uid/root procs + same-uid EPERM + same-uid pids skipped by
    /// `max_pids` — fd/region evidence absent (coverage loss, spec §16).
    pub pids_denied: u32,
    /// ESRCH mid-scan (process exited) — TOCTOU, not an error.
    pub pids_gone: u32,
    /// Every attempted fd sweep completed within budget.
    pub fd_sweep_completed: bool,
    /// Every attempted region walk completed within budget.
    pub region_sweep_completed: bool,
    /// `max_pids` hit — some table rows were never examined.
    pub pids_truncated: bool,
}

/// Full sweep result.
#[derive(Debug, Default)]
pub struct ProcessScan {
    /// Deep evidence for same-uid processes.
    pub evidence: Vec<ProcEvidence>,
    /// Shallow rows for processes outside our uid (still carries exe path).
    pub shallow: Vec<ShallowProc>,
    pub coverage: ScanCoverage,
}

/// Budget knobs for the deep sweep — the region walk is the expensive part
/// (spec §6.1 "region walk is the cost — bound it").
#[derive(Debug, Clone, Copy)]
pub struct ProcBudget {
    /// Max fd-table entries inspected per pid (`PROC_PIDLISTFDS`).
    /// Default 1024 — typical user processes hold far fewer.
    pub max_fds_per_pid: usize,
    /// Max vnode-backed regions walked per pid (`PROC_PIDREGIONPATHINFO2`
    /// iterations). Default 2048.
    pub max_regions_per_pid: usize,
    /// Max same-uid pids deep-scanned per sweep. Default 512.
    pub max_pids: usize,
    /// Whether to run the region walk at all (fd+cwd+exe evidence only
    /// when false). Default true.
    pub include_regions: bool,
}

impl Default for ProcBudget {
    fn default() -> Self {
        Self {
            max_fds_per_pid: 1024,
            max_regions_per_pid: 2048,
            max_pids: 512,
            include_regions: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Error classification helpers
// ---------------------------------------------------------------------------

fn errno_of(e: &MacOsError) -> Option<i32> {
    match e {
        MacOsError::Syscall { errno, .. } => Some(*errno),
        _ => None,
    }
}

/// True when the kernel denied inspection — coverage loss (EPERM/EACCES).
/// Spec: `pids_denied` counts EPERM on proc_pidinfo (other users/root/SIP).
pub fn is_permission_denied(e: &MacOsError) -> bool {
    matches!(errno_of(e), Some(libc::EPERM) | Some(libc::EACCES))
}

/// True when the process vanished mid-call — TOCTOU skip, not an error.
pub fn is_process_gone(e: &MacOsError) -> bool {
    matches!(errno_of(e), Some(libc::ESRCH))
}

// ---------------------------------------------------------------------------
// Small parsing helpers
// ---------------------------------------------------------------------------

/// NUL-terminated-or-bounded C string (i8 chars) -> String.
fn cstr_to_string(bytes: &[libc::c_char]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let raw: Vec<u8> = bytes[..end].iter().map(|&b| b as u8).collect();
    // SAFETY-FREE: from_bytes_with_nul on a NUL-appended owned buffer.
    let mut with_nul = raw;
    with_nul.push(0);
    CStr::from_bytes_with_nul(&with_nul)
        .map(|c| c.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// NUL-terminated-or-bounded C path -> PathBuf (empty => None).
fn cstr_to_path(bytes: &[libc::c_char]) -> Option<PathBuf> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    // c_char == i8 on macOS; OsStr::from_bytes wants &[u8].
    let raw: Vec<u8> = bytes[..end].iter().map(|&b| b as u8).collect();
    Some(PathBuf::from(OsStr::from_bytes(&raw)))
}

// ---------------------------------------------------------------------------
// Generic FFI wrappers (safe)
// ---------------------------------------------------------------------------

/// `proc_pidinfo(pid, flavor, arg, buf, size)` — raw byte-count wrapper.
///
/// # Safety
/// `buf`/`buf_len` must describe a valid writable region for the call; the
/// kernel writes at most `buf_len` bytes and returns the count written.
/// Callers here always pass `&mut` locals/Vecs that outlive the call.
fn proc_pidinfo_raw(
    pid: i32,
    flavor: libc::c_int,
    arg: u64,
    buf: *mut libc::c_void,
    buf_len: libc::c_int,
) -> Result<i32> {
    // SAFETY: buf/len contract upheld by callers (see fn docs).
    let ret = unsafe { libc::proc_pidinfo(pid, flavor, arg, buf, buf_len) };
    if ret < 0 {
        Err(last_errno("proc_pidinfo"))
    } else {
        Ok(ret)
    }
}

/// `proc_pidfdinfo(pid, fd, flavor, buf, size)` — fd-scoped variant.
fn proc_pidfdinfo_raw(
    pid: i32,
    fd: i32,
    flavor: libc::c_int,
    buf: *mut libc::c_void,
    buf_len: libc::c_int,
) -> Result<i32> {
    // SAFETY: same contract as proc_pidinfo_raw.
    let ret = unsafe { libc::proc_pidfdinfo(pid, fd, flavor, buf, buf_len) };
    if ret < 0 {
        Err(last_errno("proc_pidfdinfo"))
    } else {
        Ok(ret)
    }
}

// ---------------------------------------------------------------------------
// Typed helpers (spec §6.1)
// ---------------------------------------------------------------------------

/// `PROC_PIDT_SHORTBSDINFO` -> pid/ppid/uid/comm. Cross-uid allowed.
/// `Ok(None)` = process gone (ESRCH); `Err` = EPERM or other failure.
pub fn pidinfo_shortbsdinfo(pid: i32) -> Result<Option<ProcInfo>> {
    let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
    match proc_pidinfo_raw(
        pid,
        libc::PROC_PIDT_SHORTBSDINFO,
        0,
        &mut info as *mut _ as *mut libc::c_void,
        std::mem::size_of::<libc::proc_bsdshortinfo>() as libc::c_int,
    ) {
        // OBSERVED (macOS 26): a dead/reaped pid does NOT always yield
        // ESRCH — proc_pidshortbsdinfo can succeed with a ZEROED struct
        // (pbsi_pid == 0). Treat "no pid echoed back" as gone.
        Ok(_) if info.pbsi_pid != 0 && info.pbsi_pid as i32 == pid => Ok(Some(ProcInfo {
            pid: info.pbsi_pid as i32,
            ppid: info.pbsi_ppid as i32,
            uid: info.pbsi_uid,
            comm: cstr_to_string(&info.pbsi_comm),
        })),
        Ok(_) => Ok(None),
        Err(e) if is_process_gone(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `PROC_PIDTBSDINFO` -> start time (PID-reuse identity, spec §5.3).
/// Same-user only — EPERM for other uids.
pub fn pidinfo_bsdinfo_start(pid: i32) -> Result<Option<(u64, u64)>> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    match proc_pidinfo_raw(
        pid,
        libc::PROC_PIDTBSDINFO,
        0,
        &mut info as *mut _ as *mut libc::c_void,
        std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
    ) {
        // Same zeroed-struct-on-dead-pid behavior as SHORTBSDINFO.
        Ok(_) if info.pbi_pid != 0 => Ok(Some((info.pbi_start_tvsec, info.pbi_start_tvusec))),
        Ok(_) => Ok(None),
        Err(e) if is_process_gone(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `PROC_PIDPATHINFO` -> executable path. Cross-uid allowed by the kernel.
/// Returns `Ok(None)` for zombies/kernel_task (empty path) and ESRCH.
pub fn pidinfo_pathinfo(pid: i32) -> Result<Option<PathBuf>> {
    // PROC_PIDPATHINFO_MAXSIZE = 4*MAXPATHLEN per the header.
    let mut buf = vec![0u8; 4 * MAX_PATH_BYTES];
    match proc_pidinfo_raw(
        pid,
        PROC_PIDPATHINFO,
        0,
        buf.as_mut_ptr() as *mut libc::c_void,
        buf.len() as libc::c_int,
    ) {
        // NOTE: proc_pidpathinfo never sets *retval, so proc_pidinfo
        // returns 0 on success — the path is in `buf`, not in `n`.
        Ok(_) => {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if end == 0 {
                return Ok(None);
            }
            Ok(Some(PathBuf::from(OsStr::from_bytes(&buf[..end]))))
        }
        Err(e) if is_process_gone(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `PROC_PIDVNODEPATHINFO` -> (cwd, process-root-dir) vnode paths.
/// Same-user only. NOTE: this flavor does NOT return the executable path —
/// use `pidinfo_pathinfo` for that; cwd is the primary "process rooted
/// inside tree" evidence (spec H4/§5.2).
pub fn pidinfo_vnodepathinfo(pid: i32) -> Result<Option<(Option<PathBuf>, Option<PathBuf>)>> {
    // libc::proc_vnodepathinfo has the same 2352-byte layout; its vip_path is
    // [[c_char;32];32]. We reuse it and flatten for reading.
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    match proc_pidinfo_raw(
        pid,
        libc::PROC_PIDVNODEPATHINFO,
        0,
        &mut info as *mut _ as *mut libc::c_void,
        std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int,
    ) {
        Ok(_) => {
            let cwd = flatten_vip_path(&info.pvi_cdir.vip_path);
            let root = flatten_vip_path(&info.pvi_rdir.vip_path);
            Ok(Some((cwd, root)))
        }
        Err(e) if is_process_gone(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `[[c_char;32];32]` (libc's MAXPATHLEN workaround) -> Option<PathBuf>.
fn flatten_vip_path(path: &[[libc::c_char; 32]; 32]) -> Option<PathBuf> {
    let mut bytes = Vec::with_capacity(MAX_PATH_BYTES);
    'outer: for row in path.iter() {
        for &b in row.iter() {
            if b == 0 {
                break 'outer;
            }
            bytes.push(b as u8);
        }
    }
    if bytes.is_empty() {
        None
    } else {
        Some(PathBuf::from(OsStr::from_bytes(&bytes)))
    }
}

/// `proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO)` -> path of the file
/// backing fd `fd`. This is the "process is using this file" evidence.
/// `Ok(None)` = gone or fd no longer vnode-backed.
pub fn pidinfo_fdvnodepathinfo(pid: i32, fd: i32) -> Result<Option<PathBuf>> {
    let mut info: VnodeFdInfoWithPathRaw = unsafe { std::mem::zeroed() };
    match proc_pidfdinfo_raw(
        pid,
        fd,
        PROC_PIDFDVNODEPATHINFO,
        &mut info as *mut _ as *mut libc::c_void,
        std::mem::size_of::<VnodeFdInfoWithPathRaw>() as libc::c_int,
    ) {
        Ok(_) => Ok(cstr_to_path(&info.pvip.vip_path)),
        Err(e) if is_process_gone(&e) || errno_of(&e) == Some(libc::EINVAL) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `proc_pidinfo(pid, PROC_PIDREGIONPATHINFO2, addr)` -> the vnode-backed
/// region containing `addr` (or the NEXT vnode-backed region after `addr`,
/// per `fill_procregioninfo_onlymappedvnodes`). `Ok(None)` = no further
/// vnode regions (kernel EINVAL) or process gone.
pub fn pidinfo_regionpathinfo2(pid: i32, addr: u64) -> Result<Option<MappedRegion>> {
    let mut info: ProcRegionWithPathInfoRaw = unsafe { std::mem::zeroed() };
    match proc_pidinfo_raw(
        pid,
        PROC_PIDREGIONPATHINFO2,
        addr,
        &mut info as *mut _ as *mut libc::c_void,
        std::mem::size_of::<ProcRegionWithPathInfoRaw>() as libc::c_int,
    ) {
        Ok(_) => Ok(
            cstr_to_path(&info.prp_vip.vip_path).map(|path| MappedRegion {
                addr: info.prp_prinfo.pri_address,
                size: info.prp_prinfo.pri_size,
                path,
            }),
        ),
        // EINVAL == "no vnode-backed region at/after addr" (end of walk).
        // ENOMEM and other errnos propagate — a truncated walk must NOT
        // masquerade as a completed one (SI-6).
        Err(e) if is_process_gone(&e) || errno_of(&e) == Some(libc::EINVAL) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `PROC_PIDLISTFDS` -> raw fd table (`proc_fdinfo` entries).
/// Two-call sizing: NULL buffer returns required bytes; result capped at
/// `max_fds`. Returns `(fds, truncated)` — `truncated` means the kernel had
/// more fds than `max_fds` (or the table grew between the two calls).
pub fn pidinfo_listfds(pid: i32, max_fds: usize) -> Result<Option<(Vec<libc::proc_fdinfo>, bool)>> {
    // First call: NULL buffer -> kernel reports required size.
    let need = proc_pidinfo_raw(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)?;
    if need <= 0 {
        return Ok(Some((Vec::new(), false)));
    }
    let fd_size = std::mem::size_of::<libc::proc_fdinfo>();
    let needed = (need as usize) / fd_size;
    if needed == 0 || max_fds == 0 {
        // Nothing to inspect, or caller disabled the fd sweep entirely —
        // report as truncated so coverage stays honest.
        return Ok(Some((Vec::new(), max_fds == 0 && needed > 0)));
    }
    let take = needed.min(max_fds);
    let mut fds = vec![
        libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0
        };
        take
    ];
    let got = proc_pidinfo_raw(
        pid,
        libc::PROC_PIDLISTFDS,
        0,
        fds.as_mut_ptr() as *mut libc::c_void,
        (take * fd_size) as libc::c_int,
    )?;
    let count = ((got.max(0) as usize) / fd_size).min(take);
    fds.truncate(count);
    // Truncated if the kernel's fd count exceeded our cap (`need` includes
    // a +20-entry margin, so `needed > take` is the honest signal).
    Ok(Some((fds, needed > take)))
}

// ---------------------------------------------------------------------------
// Process table: sysctl(KERN_PROC_ALL)
// ---------------------------------------------------------------------------

const KERN_PROC_MIB_LEN: usize = 4;

/// Enumerate all processes via `sysctl({CTL_KERN, KERN_PROC,
/// KERN_PROC_ALL, 0})`, then resolve pid/ppid/uid/comm per pid with
/// `PROC_PIDT_SHORTBSDINFO` (cross-uid).
///
/// Excludes pid 0 (kernel_task) and zombies (SZOMB) per spec §5.3.
/// EPERM/ESRCH per pid are counted in `pids_denied`/`pids_gone`, never
/// silently dropped.
pub fn proc_list_all() -> Result<ProcTable> {
    let mut mib: [libc::c_int; KERN_PROC_MIB_LEN] =
        [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL, 0];

    // Two-call sizing with retry: the table can grow between calls.
    let mut size: usize = 0;
    // SAFETY: oldp=NULL -> kernel writes required size only.
    let ret = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            KERN_PROC_MIB_LEN as u32,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if ret != 0 {
        return Err(last_errno("sysctl(KERN_PROC_ALL) size"));
    }
    if size == 0 {
        return Ok(ProcTable::default());
    }

    let rec_size = std::mem::size_of::<KinfoProcRaw>();
    let mut buf: Vec<KinfoProcRaw> = Vec::new();
    let mut last_err: Option<MacOsError> = None;
    for _ in 0..3 {
        let count = size.div_ceil(rec_size);
        // SAFETY: KinfoProcRaw is a plain-old-data mirror; zeroed init then
        // overwritten by sysctl. Capacity covers `count` records.
        buf = vec![unsafe { std::mem::zeroed::<KinfoProcRaw>() }; count];
        let mut out_size = buf.len() * rec_size;
        // SAFETY: buf is valid for out_size bytes; kernel writes <= out_size.
        let ret = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                KERN_PROC_MIB_LEN as u32,
                buf.as_mut_ptr() as *mut libc::c_void,
                &mut out_size,
                std::ptr::null_mut(),
                0,
            )
        };
        if ret == 0 {
            let n = out_size / rec_size;
            buf.truncate(n);
            last_err = None;
            break;
        }
        last_err = Some(last_errno("sysctl(KERN_PROC_ALL)"));
        // ENOMEM -> table grew; re-query size and retry.
        if errno_of(last_err.as_ref().unwrap()) != Some(libc::ENOMEM) {
            break;
        }
        let mut new_size = 0usize;
        // SAFETY: size query only.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                KERN_PROC_MIB_LEN as u32,
                std::ptr::null_mut(),
                &mut new_size,
                std::ptr::null_mut(),
                0,
            )
        };
        if r != 0 {
            break;
        }
        size = new_size;
    }
    if let Some(e) = last_err {
        return Err(e);
    }

    let mut table = ProcTable::default();
    for rec in &buf {
        let pid = rec.kp_proc.p_pid;
        // kernel_task (pid 0) and zombies excluded (spec §5.3).
        if pid <= 0 || rec.kp_proc.p_stat as u32 == libc::SZOMB {
            continue;
        }
        table.pids_seen += 1;
        match pidinfo_shortbsdinfo(pid) {
            Ok(Some(info)) => table.procs.push(info),
            Ok(None) => table.pids_gone += 1,
            Err(e) if is_process_gone(&e) => table.pids_gone += 1,
            Err(e) if is_permission_denied(&e) => table.pids_denied += 1,
            Err(e) => return Err(e),
        }
    }
    Ok(table)
}

// ---------------------------------------------------------------------------
// Deep per-process scan
// ---------------------------------------------------------------------------

fn our_uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }
}

/// Deep-scan ONE process. Same-uid enforcement is internal: if `pid`'s uid
/// differs from ours, only cross-uid-allowed flavors are attempted
/// (`PROC_PIDPATHINFO` exe path) and fd/region fields stay empty — the
/// caller MUST count this as coverage loss via `shallow`/pids_denied, not
/// treat empty fd_paths as "no open files".
///
/// `Ok(None)` = process gone before we could read it (ESRCH).
/// Individual flavor failures set `denied`/completion flags rather than
/// aborting — partial evidence beats none, and coverage flags keep it
/// honest.
pub fn scan_process(pid: i32, budget: &ProcBudget) -> Result<Option<ProcEvidence>> {
    let Some(info) = pidinfo_shortbsdinfo(pid)? else {
        return Ok(None);
    };
    let mut ev = ProcEvidence {
        proc: info.clone(),
        ..Default::default()
    };

    // Executable path is cross-uid-allowed — always try.
    match pidinfo_pathinfo(pid) {
        Ok(p) => ev.exe_path = p,
        Err(e) if is_process_gone(&e) => return Ok(None),
        Err(e) if is_permission_denied(&e) => ev.denied = true,
        Err(e) => return Err(e),
    }

    // Same-uid gate (spec §6.1): deep flavors only for our own uid.
    if info.uid != our_uid() {
        ev.denied = true; // fd/region evidence unobtainable -> coverage loss
        return Ok(Some(ev));
    }

    // PID-reuse-safe identity: start time (spec §5.3).
    match pidinfo_bsdinfo_start(pid) {
        Ok(Some((s, u))) => {
            ev.start_sec = s;
            ev.start_usec = u;
        }
        Ok(None) => return Ok(None),
        Err(e) if is_process_gone(&e) => return Ok(None),
        Err(e) if is_permission_denied(&e) => ev.denied = true,
        Err(e) => return Err(e),
    }

    // cwd + root dir.
    match pidinfo_vnodepathinfo(pid) {
        Ok(Some((cwd, root))) => {
            ev.cwd = cwd;
            ev.root_dir = root;
        }
        Ok(None) => {}
        Err(e) if is_process_gone(&e) => return Ok(None),
        Err(e) if is_permission_denied(&e) => ev.denied = true,
        Err(e) => return Err(e),
    }

    // fd sweep.
    match pidinfo_listfds(pid, budget.max_fds_per_pid) {
        Ok(Some((fds, truncated))) => {
            ev.fds_truncated = truncated;
            ev.fd_sweep_completed = !truncated;
            let mut fd_err = false;
            for f in fds {
                if f.proc_fdtype != libc::PROX_FDTYPE_VNODE as u32 {
                    continue; // sockets/pipes/shm carry no vnode path
                }
                match pidinfo_fdvnodepathinfo(pid, f.proc_fd) {
                    Ok(Some(path)) => ev.fd_paths.push(FdEvidence {
                        fd: f.proc_fd,
                        path,
                    }),
                    Ok(None) => {}
                    Err(e) if is_process_gone(&e) => return Ok(None),
                    Err(e) if is_permission_denied(&e) => {
                        fd_err = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if fd_err {
                ev.denied = true;
                ev.fd_sweep_completed = false;
            }
        }
        Ok(None) => return Ok(None),
        Err(e) if is_process_gone(&e) => return Ok(None),
        Err(e) if is_permission_denied(&e) => {
            ev.denied = true;
            ev.fd_sweep_completed = false;
        }
        Err(e) => return Err(e),
    }

    // Region walk (bounded — the expensive part, spec §6.1).
    if budget.include_regions {
        match scan_regions(pid, budget.max_regions_per_pid, &mut ev) {
            RegionWalk::Done => ev.region_sweep_completed = true,
            RegionWalk::Truncated | RegionWalk::Incomplete => {
                ev.regions_truncated = true;
                ev.region_sweep_completed = false;
            }
            RegionWalk::Denied => {
                ev.denied = true;
                ev.region_sweep_completed = false;
            }
            RegionWalk::Gone => return Ok(None),
        }
    } else {
        ev.region_sweep_completed = false;
    }

    Ok(Some(ev))
}

enum RegionWalk {
    Done,
    Truncated,
    Denied,
    Gone,
    /// Unexpected per-call error — walk stopped early, coverage incomplete.
    Incomplete,
}

/// Bounded `PROC_PIDREGIONPATHINFO2` walk: each call returns the next
/// vnode-backed region at/after `addr`; iteration is `addr = region.end`.
/// Kernel EINVAL terminates the walk (mapped to `Ok(None)` by the helper).
/// Bounded per-call region budget for [`region_backed_by`]: region walks
/// are the expensive flavor (one kernel call per vnode-backed region), so
/// a targeted check stops after this many regions even if the pid's
/// address space is larger. Mirrors the `ProcBudget` default scale.
pub const MAX_REGION_BACKED_WALK: usize = 2048;

/// Targeted region-evidence check: walk `pid`'s vnode-backed regions
/// (same `PROC_PIDREGIONPATHINFO2` flavor as [`scan_regions`]) and report
/// whether any region is backed by `target` itself or a file inside it —
/// early-exit on the first hit.
///
/// This closes the fd-only veto gap: a file mmap'd by a process
/// (dylib/framework/cache, fd already closed) is invisible to the
/// `proc_pidfdinfo` fd list but visible here.
///
/// Error semantics are evidence semantics, not failures: a gone pid
/// (ESRCH), end-of-walk (EINVAL, mapped to `Ok(None)` by
/// [`pidinfo_regionpathinfo2`]), budget exhaustion, or any other kernel
/// error all yield `false` — "no evidence". Permission denials are false
/// for the same reason: the caller cannot prove usage, and coverage
/// accounting belongs to the sweep paths (`proc_paths`/`region_paths`),
/// not to this targeted probe. The walk is bounded by
/// [`MAX_REGION_BACKED_WALK`] kernel calls; callers additionally cap the
/// number of (pid, path) checks per scan, and wrap this in the same
/// per-call timeout as every other proc op (`TimeoutProcOps`).
pub fn region_backed_by(pid: i32, target: &std::path::Path) -> bool {
    if target.as_os_str().is_empty() {
        return false;
    }
    let mut addr = 0u64;
    for _ in 0..MAX_REGION_BACKED_WALK {
        match pidinfo_regionpathinfo2(pid, addr) {
            Ok(Some(region)) => {
                if region.path == target || region.path.starts_with(target) {
                    return true;
                }
                let end = region
                    .addr
                    .saturating_add(region.size)
                    .max(addr.saturating_add(1));
                if end <= addr {
                    return false;
                }
                addr = end;
            }
            // End of the vnode-region walk — no hit.
            Ok(None) => return false,
            // Gone pid or any kernel error (EPERM/EACCES included):
            // no evidence, never an error (see fn docs).
            Err(_) => return false,
        }
    }
    false
}

fn scan_regions(pid: i32, max_regions: usize, ev: &mut ProcEvidence) -> RegionWalk {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut addr = 0u64;
    for _ in 0..max_regions.max(1) {
        match pidinfo_regionpathinfo2(pid, addr) {
            Ok(Some(region)) => {
                let end = region
                    .addr
                    .saturating_add(region.size)
                    .max(addr.saturating_add(1));
                if seen.insert(region.path.clone()) {
                    ev.mapped_regions.push(region);
                }
                if end <= addr {
                    break; // no forward progress — defensive
                }
                addr = end;
            }
            Ok(None) => return RegionWalk::Done,
            Err(e) if is_process_gone(&e) => return RegionWalk::Gone,
            Err(e) if is_permission_denied(&e) => return RegionWalk::Denied,
            Err(_) => return RegionWalk::Incomplete,
        }
    }
    RegionWalk::Truncated
}

/// Full same-uid-aware sweep with coverage accounting (spec §6.1, §5.1).
///
/// * same-uid pids -> `scan_process` deep evidence (bounded by
///   `budget.max_pids`);
/// * other-uid/root pids -> counted in `pids_denied` (their fd/region
///   evidence is unobtainable — spec §16: this is coverage loss, NEVER a
///   silent skip) plus a shallow exe-path record;
/// * ESRCH anywhere -> `pids_gone`, skip-not-error.
///
/// `coverage.fd_sweep_completed`/`region_sweep_completed` are true only if
/// EVERY attempted sweep finished within budget — any truncation, EPERM,
/// or `max_pids` cutoff makes them false (SI-6 tier ceiling).
pub fn scan_processes(budget: &ProcBudget) -> Result<ProcessScan> {
    let table = proc_list_all()?;
    let mut scan = ProcessScan::default();
    scan.coverage.pids_seen = table.pids_seen;
    scan.coverage.pids_denied = table.pids_denied;
    scan.coverage.pids_gone = table.pids_gone;

    let our = our_uid();
    let mut examined = 0usize;

    for proc in &table.procs {
        // Cross-uid / root: deep flavors would EPERM — count as denied
        // coverage loss up front, but still grab the cross-uid-allowed
        // exe path for evidence.
        if proc.uid != our {
            scan.coverage.pids_denied += 1;
            let exe_path = match pidinfo_pathinfo(proc.pid) {
                Ok(p) => p,
                Err(e) if is_process_gone(&e) => {
                    scan.coverage.pids_gone += 1;
                    continue;
                }
                Err(e) if is_permission_denied(&e) => None,
                Err(e) => return Err(e),
            };
            scan.shallow.push(ShallowProc {
                proc: proc.clone(),
                exe_path,
            });
            continue;
        }

        if examined >= budget.max_pids {
            scan.coverage.pids_truncated = true;
            // Remaining same-uid pids are unexamined coverage loss too.
            scan.coverage.pids_denied += 1;
            continue;
        }
        examined += 1;

        match scan_process(proc.pid, budget)? {
            Some(ev) => {
                if ev.denied {
                    scan.coverage.pids_denied += 1;
                }
                scan.evidence.push(ev);
            }
            None => scan.coverage.pids_gone += 1,
        }
    }

    // Aggregate completion flags: true only if EVERY attempted sweep
    // finished within budget (SI-6 — any gap caps tier at UNCERTAIN).
    scan.coverage.fd_sweep_completed =
        scan.evidence.iter().all(|e| e.fd_sweep_completed) && !scan.coverage.pids_truncated;
    scan.coverage.region_sweep_completed = budget.include_regions
        && scan.evidence.iter().all(|e| e.region_sweep_completed)
        && !scan.coverage.pids_truncated;

    Ok(scan)
}
