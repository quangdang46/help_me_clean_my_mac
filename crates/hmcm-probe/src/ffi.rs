//! Minimal libc FFI for probes. ALL unsafe in hmcm-probe is confined here.
//! This crate is dev-only probe tooling — NOT shipped in the daemon; the
//! production FFI lives in hmcm-macos (spec: only hmcm-macos may contain
//! unsafe in the product). Probe findings get ported there.
#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_void, CString};
use std::os::unix::io::RawFd;

pub const F_FULLFSYNC: c_int = 51;

/// fcntl(fd, F_FULLFSYNC) — the durability primitive under test.
/// Returns Ok(()) or Err(errno).
pub fn fcntl_fullfsync(fd: RawFd) -> Result<(), i32> {
    unsafe {
        let rc = libc::fcntl(fd, F_FULLFSYNC);
        if rc == 0 {
            Ok(())
        } else {
            Err(*libc::__error())
        }
    }
}

/// open(2) thin wrapper returning RawFd or -errno.
pub fn open_path(path: &std::path::Path, flags: c_int, mode: u32) -> Result<RawFd, i32> {
    let c = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    unsafe {
        let fd = libc::open(c.as_ptr(), flags, mode as libc::c_uint);
        if fd < 0 {
            Err(*libc::__error())
        } else {
            Ok(fd)
        }
    }
}

pub fn close_fd(fd: RawFd) {
    unsafe { libc::close(fd) };
}

pub fn errno_name(errno: i32) -> String {
    let c = unsafe { libc::strerror(errno) };
    if c.is_null() {
        return format!("errno {errno}");
    }
    unsafe { std::ffi::CStr::from_ptr(c) }
        .to_string_lossy()
        .into_owned()
}

// ---- proc_pidinfo family ----

pub const PROC_PIDLISTFDS: c_int = 1;
pub const PROC_PIDFDINFO: c_int = 2; // proc_pidinfo flavor namespace: TASKALLINFO
pub const PROC_PIDTBSDINFO: c_int = 3;
// proc_pidfdinfo namespace (fd-relative):
pub const PROC_PIDFDVNODEINFO: c_int = 1;
pub const PROC_PIDFDVNODEPATHINFO_FD: c_int = 2;
pub const PROC_PIDVNODEPATHINFO: c_int = 9;
pub const PROC_PIDPATHINFO: c_int = 11;
pub const PROC_PIDT_SHORTBSDINFO: c_int = 13;
pub const PROC_PIDLISTFILEPORTS: c_int = 14;
// private flavors — NOT in public SDK header; probed empirically:
pub const PROC_PIDUNIQIDENTIFIERINFO_GUESS: c_int = 17;
pub const PROC_PIDREGIONPATHINFO2_GUESS: c_int = 22;

#[repr(C)]
#[derive(Default)]
pub struct ProcBsdInfo {
    pub pbi_flags: u32,
    pub pbi_status: u32,
    pub pbi_xstatus: u32,
    pub pbi_pid: u32,
    pub pbi_ppid: u32,
    pub pbi_uid: u32,
    pub pbi_gid: u32,
    pub pbi_ruid: u32,
    pub pbi_rgid: u32,
    pub pbi_svuid: u32,
    pub pbi_svgid: u32,
    pub rfu_1: u32,
    pub pbi_comm: [c_char; 16],
    pub pbi_name: [c_char; 32],
    pub pbi_nfiles: u32,
    pub pbi_pgid: u32,
    pub pbi_pjobc: u32,
    pub e_tdev: u32,
    pub e_tpgid: u32,
    pub pbi_nice: i32,
    pub pbi_start_tvsec: u64,
    pub pbi_start_tvusec: u64,
}

/// struct proc_bsdshortinfo — SDK sys/proc_info.h:85.
/// pid,ppid,pgid,status,comm[16],flags,uid,gid,ruid,rgid,svuid,svgid,rfu = 64B.
#[repr(C)]
#[derive(Default)]
pub struct ProcBsdShortInfo {
    pub pbsi_pid: u32,
    pub pbsi_ppid: u32,
    pub pbsi_pgid: u32,
    pub pbsi_status: u32,
    pub pbsi_comm: [c_char; 16],
    pub pbsi_flags: u32,
    pub pbsi_uid: u32,
    pub pbsi_gid: u32,
    pub pbsi_ruid: u32,
    pub pbsi_rgid: u32,
    pub pbsi_svuid: u32,
    pub pbsi_svgid: u32,
    pub pbsi_rfu: u32,
}

#[repr(C)]
#[derive(Default)]
pub struct ProcUniqueIdentifierInfo {
    pub p_uuid: [u8; 16],
    pub p_uniqueid: u64,
    pub p_puniqueid: u64,
    pub p_idversion: u32,
    pub p_reserve2: u32,
    pub p_reserve3: u64,
}

/// proc_pidinfo(pid, flavor, arg, buffer, buffersize) -> bytes or -1.
pub fn proc_pidinfo(
    pid: i32,
    flavor: c_int,
    arg: u64,
    buf: *mut c_void,
    bufsize: c_int,
) -> isize {
    unsafe { libc::proc_pidinfo(pid, flavor, arg, buf, bufsize) as isize }
}

/// proc_pidfdinfo(pid, fd, flavor, buffer, buffersize) -> bytes or -1.
/// FD-relative flavors (PROC_PIDFDVNODEPATHINFO etc.) live here, NOT in
/// proc_pidinfo — calling them via proc_pidinfo hits a different namespace.
pub fn proc_pidfdinfo(
    pid: i32,
    fd: i32,
    flavor: c_int,
    buf: *mut c_void,
    bufsize: c_int,
) -> isize {
    unsafe { libc::proc_pidfdinfo(pid, fd, flavor, buf, bufsize) as isize }
}

// ---- getpeereid ----

pub fn getpeereid(fd: RawFd) -> Result<(u32, u32), i32> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc == 0 {
        Ok((uid as u32, gid as u32))
    } else {
        Err(unsafe { *libc::__error() })
    }
}

// ---- flock ----

pub fn flock(fd: RawFd, op: c_int) -> Result<(), i32> {
    let rc = unsafe { libc::flock(fd, op) };
    if rc == 0 {
        Ok(())
    } else {
        Err(unsafe { *libc::__error() })
    }
}

// ---- sysctl ----

pub fn sysctl_by_name(name: &str) -> Result<Vec<u8>, i32> {
    let c = CString::new(name).unwrap();
    unsafe {
        let mut size: libc::size_t = 0;
        if libc::sysctlbyname(c.as_ptr(), std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) != 0 {
            return Err(*libc::__error());
        }
        let mut buf = vec![0u8; size];
        if libc::sysctlbyname(
            c.as_ptr(),
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        ) != 0
        {
            return Err(*libc::__error());
        }
        buf.truncate(size);
        Ok(buf)
    }
}
