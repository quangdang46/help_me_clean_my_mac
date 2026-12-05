//! Read-only Time Machine / APFS snapshot inventory (group 9).
//!
//! `tmutil listlocalsnapshots <mount>` lists local APFS snapshots as
//! `com.apple.TimeMachine.<date>.local` names; `tmutil listbackups`
//! lists backup destinations. Both are pure reads — no delete verb is
//! ever invoked here (snapshot thinning stays a human/`tmutil deletededupe`
//! decision outside this crate).
//!
//! ponytail: counts/names only, no sizes (tmutil has no size query;
//! `diskutil apfs listSnapshots` would need a second parser). Upgrade
//! when a size-ranked snapshot report is actually wanted.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{MacOsError, Result};

const TMUTIL: &str = "/usr/bin/tmutil";
/// Doctor calls the probe on every run; 2s keeps a hung `tmutil` from
/// stalling the report (the old 10s bound was for optional callers).
pub const DOCTOR_TMUTIL_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_TMUTIL_TIMEOUT: Duration = Duration::from_secs(10);

/// Command seam: `argv` excludes the program name; `true` means the
/// deadline hit. All implementations must be read-only verb-wise.
pub trait TmutilRunner: Send + Sync {
    fn run(&self, argv: &[&str], timeout: Duration) -> Result<(bool, Vec<u8>)>;
}

/// Real runner: piped output bounded by `timeout` (lsof.rs pattern).
/// On timeout the child is killed and whatever stdout was buffered is
/// parsed by the caller — partial inventory, never a hang.
pub struct ProcessTmutilRunner;

impl TmutilRunner for ProcessTmutilRunner {
    fn run(&self, args: &[&str], timeout: Duration) -> Result<(bool, Vec<u8>)> {
        let mut cmd = Command::new(TMUTIL);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| MacOsError::Process {
                context: "tmutil spawn",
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
                        context: "tmutil wait",
                        source: e,
                    });
                }
            }
        }
        let out = child
            .wait_with_output()
            .map_err(|e| MacOsError::Process {
                context: "tmutil output",
                source: e,
            })?;
        Ok((timed_out, out.stdout))
    }
}

/// Parse `listlocalsnapshots` output: one snapshot name per non-empty
/// line after the `Snapshots for volume group associated with...` header.
pub fn parse_local_snapshots(stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("com.apple.TimeMachine."))
        .map(str::to_string)
        .collect()
}

/// Local APFS snapshot names for `mount_path` (e.g. "/"). Read-only.
pub fn list_local_snapshots(mount: &str) -> Result<Vec<String>> {
    list_local_snapshots_with_timeout(mount, DEFAULT_TMUTIL_TIMEOUT).map(|(_, v)| v)
}

/// [`list_local_snapshots`] with an explicit timeout; returns
/// `(timed_out, names)` — partial names on timeout.
pub fn list_local_snapshots_with_timeout(
    mount: &str,
    timeout: Duration,
) -> Result<(bool, Vec<String>)> {
    list_local_snapshots_with(mount, &ProcessTmutilRunner, timeout)
}

pub fn list_local_snapshots_with(
    mount: &str,
    runner: &dyn TmutilRunner,
    timeout: Duration,
) -> Result<(bool, Vec<String>)> {
    let (timed_out, stdout) = runner.run(&["listlocalsnapshots", mount], timeout)?;
    Ok((timed_out, parse_local_snapshots(&stdout)))
}

/// Backup destination lines from `tmutil listbackups` (read-only).
/// Empty when no destination is configured.
pub fn list_backups() -> Result<Vec<String>> {
    list_backups_with_timeout(DEFAULT_TMUTIL_TIMEOUT).map(|(_, v)| v)
}

/// [`list_backups`] with an explicit timeout; `(timed_out, lines)`.
pub fn list_backups_with_timeout(timeout: Duration) -> Result<(bool, Vec<String>)> {
    list_backups_with(&ProcessTmutilRunner, timeout)
}

pub fn list_backups_with(
    runner: &dyn TmutilRunner,
    timeout: Duration,
) -> Result<(bool, Vec<String>)> {
    let (timed_out, stdout) = runner.run(&["listbackups"], timeout)?;
    let lines = String::from_utf8_lossy(&stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| !l.starts_with("No backups found"))
        .map(str::to_string)
        .collect();
    Ok((timed_out, lines))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn parses_snapshot_names_skipping_header() {
        let out = b"Snapshots for volume group associated with disk /:\n\
                    com.apple.TimeMachine.2026-12-01-120000.local\n\
                    com.apple.TimeMachine.2026-12-02-120000.local\n\n";
        let got = parse_local_snapshots(out);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], "com.apple.TimeMachine.2026-12-01-120000.local");
    }

    #[test]
    fn parses_empty_snapshot_list() {
        let out = b"Snapshots for volume group associated with disk /:\n";
        assert!(parse_local_snapshots(out).is_empty());
    }

    struct FakeRunner {
        response: Result<(bool, Vec<u8>)>,
        argv: Mutex<Vec<Vec<String>>>,
    }

    impl FakeRunner {
        fn new(stdout: &[u8]) -> Self {
            Self {
                response: Ok((false, stdout.to_vec())),
                argv: Mutex::new(Vec::new()),
            }
        }
    }

    impl TmutilRunner for FakeRunner {
        fn run(&self, argv: &[&str], _timeout: Duration) -> Result<(bool, Vec<u8>)> {
            self.argv
                .lock()
                .unwrap()
                .push(argv.iter().map(|s| s.to_string()).collect());
            match &self.response {
                Ok(v) => Ok(v.clone()),
                Err(_) => Err(MacOsError::Unsupported("fake tmutil failure")),
            }
        }
    }

    #[test]
    fn runner_receives_read_only_listlocalsnapshots_verb() {
        let runner = FakeRunner::new(
            b"com.apple.TimeMachine.2026-12-01-120000.local\ncom.apple.TimeMachine.2026-12-02-120000.local\n",
        );
        let (timed_out, names) =
            list_local_snapshots_with("/", &runner, Duration::from_millis(1)).unwrap();
        assert!(!timed_out);
        assert_eq!(names.len(), 2);
        assert_eq!(
            runner.argv.lock().unwrap().as_slice(),
            &[vec!["listlocalsnapshots", "/"]]
        );
    }

    #[test]
    fn timeout_is_a_flag_not_an_error() {
        let mut runner = FakeRunner::new(b"com.apple.TimeMachine.2026-12-01-120000.local\n");
        runner.response = Ok((true, b"com.apple.TimeMachine.2026-12-01-120000.local\n".to_vec()));
        let (timed_out, names) =
            list_local_snapshots_with("/", &runner, Duration::from_millis(1)).unwrap();
        assert!(timed_out);
        assert_eq!(names.len(), 1);
    }

    #[test]
    fn no_backups_placeholder_is_not_a_destination() {
        let runner = FakeRunner::new(b"No backups found\n");
        let (_, lines) = list_backups_with(&runner, Duration::from_millis(1)).unwrap();
        assert!(lines.is_empty());
        assert_eq!(runner.argv.lock().unwrap().as_slice(), &[vec!["listbackups"]]);
    }

    #[test]
    fn probe_error_propagates() {
        let mut runner = FakeRunner::new(b"");
        runner.response = Err(MacOsError::Unsupported("fake tmutil failure"));
        assert!(list_local_snapshots_with("/", &runner, Duration::from_millis(1)).is_err());
    }
}
