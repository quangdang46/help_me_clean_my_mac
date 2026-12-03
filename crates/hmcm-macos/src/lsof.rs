//! lsof subprocess fallback/parser (spec §6.1 row "lsof", risk
//! notes #22/#28/#29).
//!
//! Used when `proc_pidinfo` deep inspection is insufficient or
//! unavailable: same-uid processes only (lsof itself only reports
//! same-uid detail anyway; we additionally *refuse* pids not owned by
//! the effective uid — cross-uid fd data is unavailable by design,
//! §5.3).
//!
//! Two entry points, documented when each applies:
//!
//! - [`lsof_pid_paths`] — `lsof -nP -p <pid> -F pftn`: per-fd open
//!   file inventory for ONE process (fd, type, path). Cheap; use for
//!   "which of my files does this process hold" checks.
//! - [`lsof_dir_users`] — `lsof -nP +D <dir> -F pcu`: which
//!   processes have files open anywhere under `dir`. **`+D` is
//!   slow** — it stats every file under the tree and descends into
//!   mounts (spec: `+D` skips mounts only with `-x f`; we deliberately
//!   do NOT pass `-x` because quarantine/executor checks want mounted
//!   subtrees too — the 10s timeout bounds the cost and yields
//!   `timed_out=true` partial coverage, never a hang).
//!
//! mmap'd files appear with type `txt`/`mem` (risk #29) — callers
//! must not assume REG-only. Timeout ⇒ partial results flagged via
//! [`LsofReport::timed_out`], never an infinite wait (risk #22).

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::error::{last_errno, MacOsError, Result};

const LSOF: &str = "/usr/sbin/lsof";

/// Spec-mandated bound (§6.1/§45: "10s timeout").
pub const DEFAULT_LSOF_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Same-uid gate (spec: same-uid only)
// ---------------------------------------------------------------------------

extern "C" {
    /// `proc_pidinfo(pid, flavor, arg, buffer, bufsize)`.
    /// `PROC_PIDTBSDINFO = 3` returns `struct proc_bsdinfo`; we only
    /// need `pbi_uid` at byte offset 20 (five leading u32 fields:
    /// flags, status, xstatus, pid, ppid). Buffer is oversized on
    /// purpose — the kernel writes only what fits the real struct.
    fn proc_pidinfo(
        pid: i32,
        flavor: i32,
        arg: u64,
        buffer: *mut std::ffi::c_void,
        buffersize: i32,
    ) -> i32;
}

const PROC_PIDTBSDINFO: i32 = 3;
/// Offset of `pbi_uid` inside `struct proc_bsdinfo` (XNU
/// bsd/sys/proc_info.h): 5 × u32 = 20 bytes.
const PBI_UID_OFFSET: usize = 20;

/// Effective uid of `pid`, via `proc_pidinfo(PROC_PIDTBSDINFO)`.
fn pid_uid(pid: u32) -> Result<u32> {
    let mut buf = [0u8; 1024];
    // SAFETY: buffer is valid for buffersize bytes; proc_pidinfo
    // writes at most sizeof(struct proc_bsdinfo) (~648B) < 1024.
    let n = unsafe {
        proc_pidinfo(
            pid as i32,
            PROC_PIDTBSDINFO,
            0,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            buf.len() as i32,
        )
    };
    if n <= 0 {
        return Err(last_errno("proc_pidinfo(PROC_PIDTBSDINFO)"));
    }
    if (n as usize) < PBI_UID_OFFSET + 4 {
        return Err(MacOsError::Parse(
            "proc_pidinfo",
            format!("short read {n} bytes"),
        ));
    }
    Ok(u32::from_ne_bytes(
        buf[PBI_UID_OFFSET..PBI_UID_OFFSET + 4].try_into().unwrap(),
    ))
}

/// Refuse pids not owned by our euid (spec: same-uid only).
fn check_same_uid(pid: u32) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let uid = pid_uid(pid)?;
    if uid != euid {
        return Err(MacOsError::Unsupported(
            "lsof_pid_paths: pid not owned by euid (cross-uid fd data unavailable)",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Subprocess runner with timeout (partial output on timeout)
// ---------------------------------------------------------------------------

/// Run `lsof` with piped output bounded by `timeout`. On timeout the
/// child is killed and whatever stdout was buffered is still parsed —
/// callers get `timed_out=true` + partial entries (spec: timeout =
/// partial coverage, never hang).
fn run_lsof(args: &[String], timeout: Duration) -> Result<(bool, Output)> {
    let mut cmd = Command::new(LSOF);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| MacOsError::Process {
        context: "lsof spawn",
        source: e,
    })?;
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MacOsError::Process {
                    context: "lsof wait",
                    source: e,
                });
            }
        }
    }
    let out = child.wait_with_output().map_err(|e| MacOsError::Process {
        context: "lsof output",
        source: e,
    })?;
    Ok((timed_out, out))
}

// ---------------------------------------------------------------------------
// -F field parser
// ---------------------------------------------------------------------------

/// One open file descriptor entry (from `-F pftn`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsofEntry {
    /// Raw fd descriptor from lsof: numeric ("3") or named
    /// ("cwd", "txt", "mem", ...). mmap'd regions show as `txt`/`mem`
    /// (spec risk #29) — not just REG files.
    pub fd: String,
    /// File type word from the `t` field (REG, DIR, txt, mem, PIPE,
    /// unix, KQUEUE, ...). Empty if absent.
    pub fd_type: String,
    pub path: PathBuf,
}

/// `lsof_pid_paths` result. `timed_out=true` ⇒ partial coverage.
#[derive(Debug)]
pub struct LsofReport {
    pub entries: Vec<LsofEntry>,
    pub timed_out: bool,
}

/// One process using files under a scanned dir (from `+D`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LsofUser {
    pub pid: u32,
    pub user: String,
    pub command: String,
}

/// `lsof_dir_users` result. `timed_out=true` ⇒ partial coverage —
/// absence of a pid is NOT proof of non-use (spec risk #22).
#[derive(Debug)]
pub struct LsofUsersReport {
    pub users: Vec<LsofUser>,
    pub timed_out: bool,
}

/// Parse `-F` field output. Field lines are `<char><value>`; `p`
/// begins a new process block. For pid_paths we collect
/// (fd, type, name) tuples within each block; for dir_users we
/// collect (pid → user, command).
fn parse_pid_fields(stdout: &str) -> Vec<LsofEntry> {
    let mut entries = Vec::new();
    let mut fd = String::new();
    let mut fd_type = String::new();
    let mut have_fd = false;
    for line in stdout.lines() {
        if line.len() < 2 {
            continue;
        }
        let field = line.as_bytes()[0] as char;
        let rest = &line[1..];
        match field {
            'f' => {
                fd = rest.to_string();
                fd_type.clear();
                have_fd = true;
            }
            't' => fd_type = rest.to_string(),
            'n' => {
                if have_fd {
                    entries.push(LsofEntry {
                        fd: fd.clone(),
                        fd_type: fd_type.clone(),
                        path: PathBuf::from(rest),
                    });
                    have_fd = false;
                }
            }
            _ => {}
        }
    }
    entries
}

fn parse_user_fields(stdout: &str) -> Vec<LsofUser> {
    let mut users = BTreeSet::new();
    let mut pid: Option<u32> = None;
    let mut user = String::new();
    let mut command = String::new();
    let flush = |pid: &mut Option<u32>,
                 user: &mut String,
                 command: &mut String,
                 users: &mut BTreeSet<LsofUser>| {
        if let Some(p) = pid.take() {
            users.insert(LsofUser {
                pid: p,
                user: std::mem::take(user),
                command: std::mem::take(command),
            });
        }
    };
    for line in stdout.lines() {
        if line.is_empty() {
            continue;
        }
        let field = line.as_bytes()[0] as char;
        let rest = &line[1..];
        match field {
            'p' => {
                flush(&mut pid, &mut user, &mut command, &mut users);
                pid = rest.parse().ok();
            }
            'u' => user = rest.to_string(),
            'c' => command = rest.to_string(),
            _ => {}
        }
    }
    flush(&mut pid, &mut user, &mut command, &mut users);
    users.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// All open files of `pid` (same-uid only), via
/// `lsof -nP -p <pid> -F pftn`. Default 10s timeout.
///
/// # Errors
/// `Unsupported` if the pid is not owned by our euid; `Process` on
/// spawn/wait failure. Timeout is NOT an error — see
/// [`LsofReport::timed_out`].
pub fn lsof_pid_paths(pid: u32) -> Result<LsofReport> {
    lsof_pid_paths_timeout(pid, DEFAULT_LSOF_TIMEOUT)
}

/// Same as [`lsof_pid_paths`] with an explicit timeout.
pub fn lsof_pid_paths_timeout(pid: u32, timeout: Duration) -> Result<LsofReport> {
    check_same_uid(pid)?;
    let args = [
        "-nP".to_string(),
        "-p".to_string(),
        pid.to_string(),
        "-F".to_string(),
        "pftn".to_string(),
    ];
    let (timed_out, out) = run_lsof(&args, timeout)?;
    if !out.status.success() && !timed_out {
        // lsof exits 1 when the pid has no files / doesn't exist —
        // that's empty coverage, not a failure worth an Err.
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains("can't identify") && out.stdout.is_empty() {
            // Genuine error (bad args, missing binary handled at spawn).
            return Err(MacOsError::Process {
                context: "lsof -p",
                source: io::Error::new(
                    io::ErrorKind::Other,
                    format!("exit {:?}: {}", out.status.code(), stderr.trim()),
                ),
            });
        }
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(LsofReport {
        entries: parse_pid_fields(&stdout),
        timed_out,
    })
}

/// Processes with files open under `dir`, via `lsof -nP +D <dir>
/// -F pcu`. **Slow** — `+D` walks the whole tree including mounts;
/// use only when `proc_pidinfo`-based evidence is insufficient
/// (e.g. cross-checking quarantine candidates). Timeout yields
/// partial [`LsofUsersReport`].
///
/// # Errors
/// `Process` on spawn/wait failure or nonexistent dir.
pub fn lsof_dir_users(dir: &Path, timeout: Duration) -> Result<LsofUsersReport> {
    if !dir.is_dir() {
        return Err(MacOsError::Syscall {
            context: "lsof +D dir",
            errno: libc::ENOENT,
            msg: format!("{}: not a directory", dir.display()),
        });
    }
    let args = [
        "-nP".to_string(),
        "-F".to_string(),
        "pcu".to_string(),
        "+D".to_string(),
        dir.to_string_lossy().into_owned(),
    ];
    let (timed_out, out) = run_lsof(&args, timeout)?;
    if !out.status.success() && !timed_out && out.stdout.is_empty() {
        // lsof exits 1 when nothing matches under +D (empty dir / no open
        // files) — same "empty coverage, not failure" rule as -p above.
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains("can't identify") {
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Ok(LsofUsersReport {
                users: parse_user_fields(&stdout),
                timed_out,
            });
        }
        return Err(MacOsError::Process {
            context: "lsof +D",
            source: io::Error::new(
                io::ErrorKind::Other,
                format!("exit {:?}: {}", out.status.code(), stderr.trim()),
            ),
        });
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(LsofUsersReport {
        users: parse_user_fields(&stdout),
        timed_out,
    })
}

/// Convenience: [`lsof_dir_users`] with the spec 10s default.
pub fn lsof_dir_users_default(dir: &Path) -> Result<LsofUsersReport> {
    lsof_dir_users(dir, DEFAULT_LSOF_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pid_fields_collects_fd_type_path() {
        // lsof -F pftn output: p<pid>, f<fd>, t<type>, n<name>
        let out = "p123\nfcwd\ntDIR\nn/private/tmp\nftxt\ntREG\nn/etc/hosts\nfmem\ntREG\nn/usr/lib/libSystem.B.dylib\n";
        let entries = parse_pid_fields(out);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].fd, "cwd");
        assert_eq!(entries[0].fd_type, "DIR");
        assert_eq!(entries[0].path, PathBuf::from("/private/tmp"));
        assert_eq!(entries[1].fd, "txt");
        assert_eq!(entries[1].path, PathBuf::from("/etc/hosts"));
        assert_eq!(entries[2].fd, "mem");
    }

    #[test]
    fn parse_pid_fields_ignores_orphan_name_and_blank() {
        let out = "p1\nn/orphan-no-fd\n\nfcwd\n";
        let entries = parse_pid_fields(out);
        assert!(entries.is_empty(), "n without preceding f must be dropped");
    }

    #[test]
    fn parse_user_fields_dedups_and_captures_pcu() {
        // lsof -F pcu: p<pid> u<user> c<command>
        let out = "p100\nualice\ncvim\np100\nualice\ncvim\np200\nubob\nczsh\n";
        let users = parse_user_fields(out);
        assert_eq!(users.len(), 2, "same (pid,user,cmd) dedups");
        assert!(users.contains(&LsofUser {
            pid: 100,
            user: "alice".into(),
            command: "vim".into()
        }));
        assert!(users.contains(&LsofUser {
            pid: 200,
            user: "bob".into(),
            command: "zsh".into()
        }));
    }

    #[test]
    fn parse_user_fields_flushes_last_block() {
        let out = "p42\nuroot\ndaemon\n";
        let users = parse_user_fields(out);
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].pid, 42);
    }
}
