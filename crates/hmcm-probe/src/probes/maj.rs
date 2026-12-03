//! Probe maj (bead help_me_clean_my_mac-maj):
//! F_FULLFSYNC on files AND directory fds — semantics, ENOTSUP behavior
//! per fs type, latency measurement (spec §12.3, §52.4, S33.4).
//!
//! Output: JSON report on stdout.

use serde_json::json;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::time::Instant;

use crate::ffi;

fn probe_path(label: &str, dir_fd_path: &std::path::Path, file_path: &std::path::Path) -> serde_json::Value {
    let mut out = json!({"label": label});

    // --- file fsync ---
    let f = OpenOptions::new().write(true).create(true).truncate(true).open(file_path);
    match f {
        Ok(mut file) => {
            let _ = file.write_all(b"hmcm-probe");
            let fd = file.as_raw_fd();
            let t = Instant::now();
            let r = ffi::fcntl_fullfsync(fd);
            let us = t.elapsed().as_micros();
            out["file_fullfsync"] = match r {
                Ok(()) => json!({"ok": true, "latency_us": us}),
                Err(e) => json!({"ok": false, "errno": e, "err": ffi::errno_name(e), "latency_us": us}),
            };
            // compare plain fsync latency
            let t2 = Instant::now();
            let r2 = unsafe { libc::fsync(fd) };
            let e2 = if r2 == 0 { None } else { Some(unsafe { *libc::__error() }) };
            out["file_fsync"] = json!({
                "ok": e2.is_none(),
                "errno": e2,
                "err": e2.map(ffi::errno_name),
                "latency_us": t2.elapsed().as_micros(),
            });
        }
        Err(e) => out["file_fullfsync"] = json!({"ok": false, "io_error": e.to_string()}),
    }

    // --- directory fsync (open dir O_RDONLY) ---
    match ffi::open_path(dir_fd_path, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0) {
        Ok(dfd) => {
            let t = Instant::now();
            let r = ffi::fcntl_fullfsync(dfd);
            let us = t.elapsed().as_micros();
            out["dir_fullfsync"] = match r {
                Ok(()) => json!({"ok": true, "latency_us": us}),
                Err(e) => json!({"ok": false, "errno": e, "err": ffi::errno_name(e), "latency_us": us}),
            };
            let t2 = Instant::now();
            let r2 = unsafe { libc::fsync(dfd) };
            let e2 = if r2 == 0 { None } else { Some(unsafe { *libc::__error() }) };
            out["dir_fsync"] = json!({
                "ok": e2.is_none(),
                "errno": e2,
                "err": e2.map(ffi::errno_name),
                "latency_us": t2.elapsed().as_micros(),
            });
            ffi::close_fd(dfd);
        }
        Err(e) => out["dir_fullfsync"] = json!({"ok": false, "open_errno": e, "err": ffi::errno_name(e)}),
    }
    out
}

pub fn run() -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let dir = tmp.path().to_path_buf();
    let file = dir.join("probe.bin");
    File::create(&file).map_err(|e| e.to_string())?;

    // Candidate fs locations: default tempdir (APFS Data volume),
    // $TMPDIR, /tmp, $HOME, and any mounted volumes under /Volumes.
    let mut targets: Vec<(String, PathBuf, PathBuf)> = vec![
        ("tempdir".into(), dir.clone(), file.clone()),
        ("tmpdir_env".into(), std::env::var("TMPDIR").unwrap_or_default().into(), PathBuf::from(std::env::var("TMPDIR").unwrap_or_default()).join("hmcm-probe-maj.bin")),
        ("tmp".into(), PathBuf::from("/tmp"), PathBuf::from("/tmp/hmcm-probe-maj.bin")),
        ("home".into(), std::env::var("HOME").unwrap_or_default().into(), PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".hmcm-probe-maj.bin")),
    ];
    // any /Volumes/* mounts
    if let Ok(rd) = std::fs::read_dir("/Volumes") {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                targets.push((
                    format!("volume:{}", p.display()),
                    p.clone(),
                    p.join(".hmcm-probe-maj.bin"),
                ));
            }
        }
    }
    // exotic fs candidates (expected ENOTSUP/EINVAL — document, don't fail)
    targets.push(("devfs".into(), PathBuf::from("/dev"), PathBuf::from("/dev/hmcm-probe-maj.bin")));

    let mut results = Vec::new();
    for (label, d, f) in &targets {
        // skip file-open on dirs where we can't create (e.g. /dev)
        results.push(probe_path(label, d, f));
    }

    // cleanup stray probe files
    for (_, _, f) in &targets {
        let _ = std::fs::remove_file(f);
    }

    // batch of 100 fullfsyncs on one file for throughput estimate
    let batch_file = dir.join("batch.bin");
    let bf = OpenOptions::new().write(true).create(true).open(&batch_file).map_err(|e| e.to_string())?;
    let fd = bf.as_raw_fd();
    let t = Instant::now();
    let mut ok = 0u32;
    let mut first_err = None;
    for _ in 0..100 {
        match ffi::fcntl_fullfsync(fd) {
            Ok(()) => ok += 1,
            Err(e) => {
                first_err = Some(e);
                break;
            }
        }
    }
    let elapsed = t.elapsed();
    let batch = json!({
        "ops": 100,
        "ok": ok,
        "first_errno": first_err,
        "err": first_err.map(ffi::errno_name),
        "total_ms": elapsed.as_millis(),
        "per_op_us": if ok > 0 { elapsed.as_micros() / ok as u128 } else { 0 },
    });

    let report = json!({
        "probe": "maj",
        "bead": "help_me_clean_my_mac-maj",
        "sw_vers": std::process::Command::new("sw_vers")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned()),
        "targets": results,
        "batch_100_fullfsync_file": batch,
        "conclusion_inputs": {
            "dir_fullfsync_supported": results.iter().any(|r| r["dir_fullfsync"]["ok"] == true),
            "file_fullfsync_supported": results.iter().any(|r| r["file_fullfsync"]["ok"] == true),
        }
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}
