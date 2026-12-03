//! launchctl wrapper (spec §6.1 row "launchd", §13.4 plist, §40
//! install/uninstall flow).
//!
//! Thin subprocess wrappers over `/bin/launchctl` for the gui domain:
//! `bootstrap`, `bootout`, `print`, `kickstart`, `print-disabled`.
//! All functions return a [`LaunchctlOutput`] capturing rc/stdout/
//! stderr; spawn failure or timeout is the only `Err` — nonzero exit
//! codes are data, not errors (callers parse `print` output).
//!
//! ## Path rules (S52.2 P1.3)
//!
//! Plist paths MUST be absolute and contain no `~` — launchd does not
//! expand tildes and the daemon runs with a minimal environment.
//! [`validate_plist_path`] enforces this before any subprocess call.
//!
//! ## Timeouts
//!
//! `launchctl print` can block on a wedged service; every invocation
//! is bounded by [`LAUNCHCTL_TIMEOUT`] via a `try_wait` poll loop
//! (macOS has no `timeout(1)`). On timeout the child is killed and the
//! call returns `Err(MacOsError::Process)` — never hangs.

use std::io;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::error::{MacOsError, Result};

const LAUNCHCTL: &str = "/bin/launchctl";

/// Hard bound for any single launchctl invocation.
pub const LAUNCHCTL_TIMEOUT: Duration = Duration::from_secs(15);

/// The daemon's launchd label (§13.4).
pub const DAEMON_LABEL: &str = "ai.hmcm.daemon";

/// Result of a launchctl invocation.
#[derive(Debug)]
pub struct LaunchctlOutput {
    /// Process exit code (`None` if killed by signal — shouldn't
    /// happen since we only kill on timeout, which is `Err`).
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// True if the call timed out — only possible via the internal
    /// runner; kept for completeness.
    pub timed_out: bool,
}

impl LaunchctlOutput {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

// ---------------------------------------------------------------------------
// Domain / target helpers
// ---------------------------------------------------------------------------

/// `gui/<uid>` for the current effective uid — the only domain v1
/// uses (agent runs in the user GUI session).
pub fn gui_domain() -> String {
    // SAFETY: geteuid is always safe.
    let uid = unsafe { libc::geteuid() };
    format!("gui/{uid}")
}

/// Full service target `gui/<uid>/<label>` for `launchctl print` etc.
pub fn service_target(label: &str) -> String {
    format!("{}/{label}", gui_domain())
}

/// Convenience for the HMCM daemon target.
pub fn daemon_target() -> String {
    service_target(DAEMON_LABEL)
}

// ---------------------------------------------------------------------------
// Validation (S52.2 P1.3)
// ---------------------------------------------------------------------------

/// Validate a plist path for launchd: must be absolute, contain no
/// `~` in any component, exist, and be a regular file.
///
/// # Errors
/// `MacOsError::Syscall{errno: EINVAL}` on rule violations;
/// `last_errno`-style errors on `stat` failure.
pub fn validate_plist_path(path: &Path) -> Result<()> {
    let invalid = |msg: &str| MacOsError::Syscall {
        context: "launchd plist path",
        errno: libc::EINVAL,
        msg: msg.to_string(),
    };

    if !path.is_absolute() {
        return Err(invalid("path must be absolute"));
    }
    for comp in path.components() {
        if let std::path::Component::Normal(os) = comp {
            if os.as_encoded_bytes().contains(&b'~') {
                return Err(invalid("path must not contain '~'"));
            }
        }
    }
    let md = std::fs::metadata(path).map_err(|e| {
        MacOsError::Syscall {
            context: "stat plist",
            errno: e.raw_os_error().unwrap_or(0),
            msg: e.to_string(),
        }
    })?;
    if !md.is_file() {
        return Err(invalid("path is not a regular file"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Subprocess runner with timeout
// ---------------------------------------------------------------------------

/// Run `cmd` with piped output, bounded by `timeout`. Polls
/// `try_wait` every 20 ms; kills + reaps on expiry →
/// `Err(MacOsError::Process)` with `io::ErrorKind::TimedOut`.
fn run(cmd: &mut Command, timeout: Duration) -> Result<(bool, Output)> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| MacOsError::Process {
        context: "launchctl spawn",
        source: e,
    })?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(MacOsError::Process {
                        context: "launchctl timeout",
                        source: io::Error::new(
                            io::ErrorKind::TimedOut,
                            "launchctl exceeded timeout",
                        ),
                    });
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MacOsError::Process {
                    context: "launchctl wait",
                    source: e,
                });
            }
        }
    }
    let out = child.wait_with_output().map_err(|e| MacOsError::Process {
        context: "launchctl output",
        source: e,
    })?;
    Ok((false, out))
}

fn into_output(out: Output) -> LaunchctlOutput {
    LaunchctlOutput {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        timed_out: false,
    }
}

fn launchctl(args: &[&str]) -> Result<LaunchctlOutput> {
    let mut cmd = Command::new(LAUNCHCTL);
    cmd.args(args);
    let (_to, out) = run(&mut cmd, LAUNCHCTL_TIMEOUT)?;
    Ok(into_output(out))
}

// ---------------------------------------------------------------------------
// Operations (§13.4 / §40)
// ---------------------------------------------------------------------------

/// `launchctl bootstrap <gui_domain> <plist_path>` — install/start the
/// daemon job. Validates the plist path first (S52.2 P1.3).
pub fn bootstrap(plist_path: &Path) -> Result<LaunchctlOutput> {
    validate_plist_path(plist_path)?;
    let domain = gui_domain();
    let path = plist_path.to_string_lossy().into_owned();
    launchctl(&["bootstrap", &domain, &path])
}

/// `launchctl bootout <target>` — stop and remove the job. `target`
/// may be a full service target (`gui/<uid>/<label>`) or a plist
/// path; pass [`daemon_target`] for the daemon.
///
/// NOTE (§13.4): the daemon's self-shutdown path MUST use bootout —
/// a plain `exit(0)` would trigger `KeepAlive=true` respawn.
pub fn bootout(target: &str) -> Result<LaunchctlOutput> {
    launchctl(&["bootout", target])
}

/// `launchctl print <target>` — full service state dump; parse
/// `state = ` / `pid = ` lines for status (§40 status command).
pub fn print(target: &str) -> Result<LaunchctlOutput> {
    launchctl(&["print", target])
}

/// `launchctl kickstart [-k] <target>` — restart the service.
/// `kill_first` maps to `-k` (kill before starting).
pub fn kickstart(target: &str, kill_first: bool) -> Result<LaunchctlOutput> {
    if kill_first {
        launchctl(&["kickstart", "-k", target])
    } else {
        launchctl(&["kickstart", target])
    }
}

/// `launchctl print-disabled <gui_domain>` — list disabled services;
/// check whether our label appears (install should warn if disabled).
pub fn print_disabled() -> Result<LaunchctlOutput> {
    let domain = gui_domain();
    launchctl(&["print-disabled", &domain])
}

/// `launchctl enable <target>` / `disable <target>` — used by doctor
/// remediation hints. Exposed for completeness; rarely needed.
pub fn enable(target: &str) -> Result<LaunchctlOutput> {
    launchctl(&["enable", target])
}
pub fn disable(target: &str) -> Result<LaunchctlOutput> {
    launchctl(&["disable", target])
}
