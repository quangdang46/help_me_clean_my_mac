//! Probe mw3 (bead help_me_clean_my_mac-mw3):
//! proc_pidinfo flavors, same-uid coverage reality, getpeereid, flock
//! (spec §5.3, §6.1, §13.3, S33/§52.4).
//!
//! Output: JSON report on stdout.

use serde_json::{json, Value};
use std::mem::size_of;
use std::os::unix::io::AsRawFd;

use crate::ffi;

fn cstr(buf: &[i8]) -> String {
    let bytes: Vec<u8> = buf.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn probe_flavors(pid: i32) -> serde_json::Value {
    let mut out = serde_json::Map::new();

    // PROC_PIDTBSDINFO (3) — full bsd info
    let mut info = ffi::ProcBsdInfo::default();
    let n = ffi::proc_pidinfo(
        pid,
        ffi::PROC_PIDTBSDINFO,
        0,
        &mut info as *mut _ as *mut std::ffi::c_void,
        size_of::<ffi::ProcBsdInfo>() as i32,
    );
    out.insert("pidtb_sdinfo".into(), if n > 0 {
        json!({"ok": true, "bytes": n, "pid": info.pbi_pid, "uid": info.pbi_uid,
               "comm": cstr(&info.pbi_comm), "start_tvsec": info.pbi_start_tvsec,
               "start_tvusec": info.pbi_start_tvusec, "status": info.pbi_status})
    } else {
        let e = unsafe { *libc::__error() };
        json!({"ok": false, "errno": e, "err": ffi::errno_name(e)})
    });

    // PROC_PIDT_SHORTBSDINFO (13) — cross-uid identity fields
    let mut sinfo = ffi::ProcBsdShortInfo::default();
    let n = ffi::proc_pidinfo(
        pid,
        ffi::PROC_PIDT_SHORTBSDINFO,
        0,
        &mut sinfo as *mut _ as *mut std::ffi::c_void,
        size_of::<ffi::ProcBsdShortInfo>() as i32,
    );
    out.insert("pidt_shortbsdinfo".into(), if n > 0 {
        json!({"ok": true, "bytes": n, "pid": sinfo.pbsi_pid, "ppid": sinfo.pbsi_ppid,
               "uid": sinfo.pbsi_uid, "status": sinfo.pbsi_status,
               "comm": cstr(&sinfo.pbsi_comm)})
    } else {
        let e = unsafe { *libc::__error() };
        json!({"ok": false, "errno": e, "err": ffi::errno_name(e)})
    });

    // PROC_PIDPATHINFO (11) — cwd path of target (MAXPATHLEN buffer)
    let mut pbuf = vec![0u8; 4096];
    let n = ffi::proc_pidinfo(
        pid,
        ffi::PROC_PIDPATHINFO,
        0,
        pbuf.as_mut_ptr() as *mut std::ffi::c_void,
        pbuf.len() as i32,
    );
    out.insert("pidpathinfo_cwd".into(), if n > 0 {
        let s = unsafe {
            std::ffi::CStr::from_ptr(pbuf.as_ptr() as *const i8)
        }
        .to_string_lossy()
        .into_owned();
        json!({"ok": true, "bytes": n, "path": s})
    } else {
        let e = unsafe { *libc::__error() };
        json!({"ok": false, "errno": e, "err": ffi::errno_name(e)})
    });

    // PROC_PIDLISTFDS (1) — arg=0 returns n*PROC_PIDLISTFD_SIZE bytes
    let n = ffi::proc_pidinfo(
        pid,
        ffi::PROC_PIDLISTFDS,
        0,
        std::ptr::null_mut(),
        0,
    );
    out.insert("pidlistfds_bytes".into(), if n > 0 {
        json!({"ok": true, "bytes": n})
    } else {
        let e = unsafe { *libc::__error() };
        json!({"ok": false, "errno": e, "err": ffi::errno_name(e)})
    });

    // PROC_PIDVNODEPATHINFO (9) — cwd vnode info
    let mut buf = vec![0u8; 4096];
    let n = ffi::proc_pidinfo(
        pid,
        ffi::PROC_PIDVNODEPATHINFO,
        0,
        buf.as_mut_ptr() as *mut std::ffi::c_void,
        buf.len() as i32,
    );
    out.insert("pidvnodepathinfo".into(), if n > 0 {
        json!({"ok": true, "bytes": n})
    } else {
        let e = unsafe { *libc::__error() };
        json!({"ok": false, "errno": e, "err": ffi::errno_name(e)})
    });

    // PROC_PIDFDVNODEPATHINFO — fd-relative: proc_pidfdinfo(pid, fd, 2, …)
    // try fd numbers 0..3 (may not exist → EBADF is fine, document)
    let mut fd_results = Vec::new();
    for fdnum in 0..4i32 {
        let mut fbuf = vec![0u8; 4096];
        let n = ffi::proc_pidfdinfo(
            pid,
            fdnum,
            ffi::PROC_PIDFDVNODEPATHINFO_FD,
            fbuf.as_mut_ptr() as *mut std::ffi::c_void,
            fbuf.len() as i32,
        );
        fd_results.push(if n > 0 {
            json!({"fd": fdnum, "ok": true, "bytes": n})
        } else {
            let e = unsafe { *libc::__error() };
            json!({"fd": fdnum, "ok": false, "errno": e, "err": ffi::errno_name(e)})
        });
    }
    out.insert("pidfdvnodepathinfo_fds0_3".into(), json!(fd_results));

    // Private-flavor empirical scan: flavors 17..=24 via proc_pidinfo with
    // a generous buffer — records which (if any) return data. These are the
    // XNU-private UNIQIDENTIFIER/REGIONPATHINFO2/3 candidates (not in the
    // public SDK header); errno distinguishes EINVAL vs ENOMEM.
    let mut scan = Vec::new();
    for flavor in 17..=24 {
        let mut sbuf = vec![0u8; 16384];
        let n = ffi::proc_pidinfo(
            pid,
            flavor,
            0,
            sbuf.as_mut_ptr() as *mut std::ffi::c_void,
            sbuf.len() as i32,
        );
        scan.push(if n > 0 {
            json!({"flavor": flavor, "ok": true, "bytes": n})
        } else {
            let e = unsafe { *libc::__error() };
            json!({"flavor": flavor, "ok": false, "errno": e, "err": ffi::errno_name(e)})
        });
    }
    out.insert("private_flavor_scan_17_24".into(), json!(scan));

    serde_json::Value::Object(out)
}

fn probe_getpeereid() -> serde_json::Value {
    // AF_UNIX socketpair — getpeereid on one end returns our own creds.
    let mut sv: [libc::c_int; 2] = [-1, -1];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM,
            0,
            sv.as_mut_ptr(),
        )
    };
    if rc != 0 {
        let e = unsafe { *libc::__error() };
        return json!({"ok": false, "errno": e, "err": ffi::errno_name(e)});
    }
    let r = ffi::getpeereid(sv[0]);
    let _ = unsafe { libc::close(sv[0]) };
    let _ = unsafe { libc::close(sv[1]) };
    match r {
        Ok((uid, gid)) => json!({
            "ok": true,
            "uid": uid, "gid": gid,
            "uid_matches_getuid": uid == unsafe { libc::getuid() },
            "gid_matches_getgid": gid == unsafe { libc::getgid() },
        }),
        Err(e) => json!({"ok": false, "errno": e, "err": ffi::errno_name(e)}),
    }
}

fn probe_flock() -> serde_json::Value {
    let tmp = match tempfile::NamedTempFile::new() {
        Ok(t) => t,
        Err(e) => return json!({"ok": false, "err": e.to_string()}),
    };
    let fd1 = tmp.as_file().as_raw_fd();
    // open a second fd on same file
    let p = tmp.path().to_path_buf();
    let fd2 = match ffi::open_path(&p, libc::O_RDWR, 0) {
        Ok(f) => f,
        Err(e) => return json!({"ok": false, "open2_errno": e, "err": ffi::errno_name(e)}),
    };

    let mut out = serde_json::Map::new();
    // exclusive nonblocking on fd1
    let r1 = ffi::flock(fd1, libc::LOCK_EX | libc::LOCK_NB);
    out.insert("lock_ex_nb_fd1".into(), match r1 {
        Ok(()) => json!({"ok": true}),
        Err(e) => json!({"ok": false, "errno": e, "err": ffi::errno_name(e)}),
    });
    // second exclusive nonblocking on fd2 — expect EWOULDBLOCK
    let r2 = ffi::flock(fd2, libc::LOCK_EX | libc::LOCK_NB);
    out.insert("lock_ex_nb_fd2_expect_eagain".into(), match r2 {
        Ok(()) => json!({"ok": true, "unexpected": "second lock acquired"}),
        Err(e) => json!({"ok": false, "errno": e, "err": ffi::errno_name(e),
                          "is_eagain": e == libc::EWOULDBLOCK || e == libc::EAGAIN}),
    });
    // unlock fd1, retry fd2
    let _ = ffi::flock(fd1, libc::LOCK_UN);
    let r3 = ffi::flock(fd2, libc::LOCK_EX | libc::LOCK_NB);
    out.insert("lock_ex_nb_fd2_after_unlock".into(), match r3 {
        Ok(()) => json!({"ok": true}),
        Err(e) => json!({"ok": false, "errno": e, "err": ffi::errno_name(e)}),
    });
    let _ = ffi::flock(fd2, libc::LOCK_UN);
    // CLOEXEC check: fcntl F_GETFD
    let flags = unsafe { libc::fcntl(fd1, libc::F_GETFD) };
    out.insert("fd_cloexec_default".into(), json!({
        "fdflags": flags,
        "cloexec_set": flags >= 0 && (flags & libc::FD_CLOEXEC) != 0,
    }));
    ffi::close_fd(fd2);
    serde_json::Value::Object(out)
}

fn proc_table_sample() -> (Vec<i32>, usize, usize) {
    // proc_listallpids — pid list without kinfo_proc layout guessing.
    // libc crate does not expose kinfo_proc; bufsize query then fill.
    let elem = size_of::<i32>();
    unsafe {
        // query size
        let need = libc::proc_listallpids(std::ptr::null_mut(), 0);
        if need <= 0 {
            return (vec![], 0, elem);
        }
        let bytes = (need as usize) * 2 + elem * 64; // headroom
        let mut buf = vec![0i32; bytes / elem];
        let n = libc::proc_listallpids(
            buf.as_mut_ptr() as *mut libc::c_void,
            (buf.len() * elem) as libc::c_int,
        );
        if n <= 0 {
            return (vec![], 0, elem);
        }
        let count = (n as usize) / elem;
        let pids: Vec<i32> = buf[..count].iter().copied().filter(|&p| p > 0).collect();
        (pids, count, elem)
    }
}

pub fn run() -> Result<(), String> {
    let my_pid = unsafe { libc::getpid() };
    let my_uid = unsafe { libc::getuid() };

    // --- 1. proc_pidinfo flavors on SELF ---
    let self_flavors = probe_flavors(my_pid);

    // --- 2. proc table via sysctl ---
    let (pids, kp_count, kp_size) = proc_table_sample();

    // --- 3. same-uid coverage: probe SHORTBSDINFO + LISTFDS + FDVNODEPATHINFO
    // on up to 25 same-uid pids (exclude self already covered)
    let mut same_uid_ok = 0usize;
    let mut same_uid_denied = 0usize;
    let mut other_uid_seen = 0usize;
    let mut other_uid_short_ok = 0usize;
    let mut other_uid_deep_denied = 0usize;
    let mut sampled: Vec<serde_json::Value> = Vec::new();

    let mut checked = 0usize;
    for &pid in pids.iter().filter(|&&p| p > 0 && p != my_pid) {
        if checked >= 60 {
            break;
        }
        checked += 1;
        let mut sinfo = ffi::ProcBsdShortInfo::default();
        let n = ffi::proc_pidinfo(
            pid,
            ffi::PROC_PIDT_SHORTBSDINFO,
            0,
            &mut sinfo as *mut _ as *mut std::ffi::c_void,
            size_of::<ffi::ProcBsdShortInfo>() as i32,
        );
        if n <= 0 {
            continue; // pid gone
        }
        let uid = sinfo.pbsi_uid;
        if uid == my_uid {
            // deep probe: LISTFDS count
            let nf = ffi::proc_pidinfo(pid, ffi::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
            if nf > 0 {
                same_uid_ok += 1;
            } else {
                same_uid_denied += 1;
            }
            if sampled.len() < 12 {
                sampled.push(json!({
                    "pid": pid, "uid": uid, "scope": "same_uid",
                    "listfds_ok": nf > 0,
                    "listfds_errno": if nf <= 0 { Some(unsafe { *libc::__error() }) } else { None },
                }));
            }
        } else {
            other_uid_seen += 1;
            if n > 0 {
                other_uid_short_ok += 1;
            }
            // deep probe should be denied
            let nf = ffi::proc_pidinfo(pid, ffi::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
            if nf <= 0 {
                other_uid_deep_denied += 1;
            }
            if sampled.len() < 12 {
                sampled.push(json!({
                    "pid": pid, "uid": uid, "scope": "other_uid",
                    "shortbsdinfo_ok": n > 0,
                    "listfds_ok": nf > 0,
                    "listfds_errno": if nf <= 0 { Some(unsafe { *libc::__error() }) } else { None },
                }));
            }
        }
    }

    // --- 4. getpeereid + flock ---
    let peereid = probe_getpeereid();
    let flock_res = probe_flock();

    // --- 5. boot session uuid ---
    let boot_uuid = ffi::sysctl_by_name("kern.bootsessionuuid")
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim_end_matches('\0').to_string());

    let report = json!({
        "probe": "mw3",
        "bead": "help_me_clean_my_mac-mw3",
        "host": {
            "pid": my_pid, "uid": my_uid,
            "sw_vers": std::process::Command::new("sw_vers")
                .output().ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned()),
        },
        "boot_uuid": boot_uuid,
        "proc_table": {
            "sysctl_kern_proc_all_ok": kp_count > 0,
            "kinfo_proc_size": kp_size,
            "proc_count": kp_count,
            "pids_collected": pids.len(),
        },
        "self_flavors": self_flavors,
        "coverage_sample": {
            "checked": checked,
            "same_uid_deep_ok": same_uid_ok,
            "same_uid_deep_denied": same_uid_denied,
            "other_uid_seen": other_uid_seen,
            "other_uid_shortbsdinfo_ok": other_uid_short_ok,
            "other_uid_deep_denied": other_uid_deep_denied,
            "same_uid_coverage_pct": if same_uid_ok + same_uid_denied > 0 {
                json!(same_uid_ok as f64 / (same_uid_ok + same_uid_denied) as f64 * 100.0)
            } else {
                Value::Null
            },
            "sampled": sampled,
        },
        "getpeereid": peereid,
        "flock": flock_res,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}
