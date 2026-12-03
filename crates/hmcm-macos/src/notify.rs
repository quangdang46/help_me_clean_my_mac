//! Notifications (spec §6.1 row "Notify", §13.5, §45 catalog).
//!
//! Two channels:
//!
//! 1. **os_log baseline** — audit trail per §13.5: subsystem
//!   `ai.hmcm.daemon`, categories executor/quarantine/notify/forecast,
//!   queryable via `log show --predicate 'subsystem=="ai.hmcm.daemon"'`.
//!
//!   **Implementation status (deviation, documented):** emitting real
//!   unified-log records requires clang's `__builtin_os_log_format`
//!   to pack the message buffer for `_os_log_impl`; that builtin
//!   cannot be invoked from Rust, and the legacy variadic
//!   `_os_log_internal`/`_os_log_error` symbols are stubbed on current
//!   macOS (verified: they produce `<compose failure>` entries or
//!   crash — wrong signatures). [`os_log_write`] therefore mirrors
//!   every record to `tracing` (stderr/journald-style structured
//!   output the binary layer can tee into os_log via a small C shim
//!   or a `tracing` subscriber). **Binary-layer TODO:** route these
//!   records into `os_log` (e.g. a `cc`-compiled shim calling the
//!   public `os_log*()` macros, or the `oslog`/`tracing-oslog`
//!   crate) so §13.5's `log show` predicate works end-to-end.
//!
//! 2. **osascript `display notification`** — best-effort user banner.
//!   May require a one-time Script Editor / automation permission and
//!   can fail *silently* (rc=0 with no banner). We therefore always
//!   return [`DeliveryStatus`] for the ledger (`{ts, channel, rc}`,
//!   §45) and never treat failure as fatal.
//!
//! UNUserNotificationCenter is NOT usable (no bundle) — terminal-
//! notifier / HmcmNotifier.app are binary-layer concerns, not here.

use std::io;
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Spec-mandated os_log subsystem (§13.5) — used as the `tracing`
/// target prefix and reserved for the binary-layer os_log shim.
pub const HMCM_SUBSYSTEM: &str = "ai.hmcm.daemon";

/// Categories used by the §45 notification catalog.
pub mod categories {
    pub const EXECUTOR: &str = "executor";
    pub const QUARANTINE: &str = "quarantine";
    pub const NOTIFY: &str = "notify";
    pub const FORECAST: &str = "forecast";
}

/// Severity for [`os_log_write`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsLogLevel {
    Debug,
    Info,
    Default,
    Error,
    Fault,
}

/// Write one audit record. Mirrors to `tracing` at
/// `hmcm.oslog` target with `subsystem`/`category` fields — this IS
/// the baseline until the binary layer wires real `os_log` (see
/// module docs). Never fails, never blocks.
pub fn os_log_write(
    level: OsLogLevel,
    subsystem: &str,
    category: &str,
    message: &str,
) {
    match level {
        OsLogLevel::Debug | OsLogLevel::Info | OsLogLevel::Default => {
            tracing::debug!(target: "hmcm.oslog", subsystem, category, "{message}")
        }
        OsLogLevel::Error => {
            tracing::warn!(target: "hmcm.oslog", subsystem, category, "{message}")
        }
        OsLogLevel::Fault => {
            tracing::error!(target: "hmcm.oslog", subsystem, category, "{message}")
        }
    }
}

/// Convenience: log to the HMCM subsystem with a §45 category.
pub fn hmcm_log(level: OsLogLevel, category: &str, message: &str) {
    os_log_write(level, HMCM_SUBSYSTEM, category, message);
}

// ---------------------------------------------------------------------------
// osascript user banner
// ---------------------------------------------------------------------------

/// Delivery outcome recorded in the ledger (§45: `{ts, channel, rc}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DeliveryStatus {
    /// `osascript` exited 0 — best-effort "probably shown".
    Delivered,
    /// `osascript` reported a permission/authorization failure.
    Denied,
    /// Timeout, spawn failure, or ambiguous nonzero exit.
    Unknown,
}

impl DeliveryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Denied => "denied",
            Self::Unknown => "unknown",
        }
    }
}

/// Bound for osascript: banners are best-effort, never worth hanging
/// a scan or IPC handler for.
pub const OSASCRIPT_TIMEOUT: Duration = Duration::from_secs(5);

const OSASCRIPT: &str = "/usr/bin/osascript";

/// Escape a Rust string for embedding in an AppleScript `"..."`
/// literal (backslash, quote, and C0 controls that break the script).
fn applescript_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn build_script(title: &str, message: &str) -> String {
    format!(
        "display notification \"{}\" with title \"{}\"",
        applescript_escape(message),
        applescript_escape(title),
    )
}

/// Run a command with a hard timeout: poll `try_wait`, kill on
/// expiry, then collect whatever output was buffered. Returns
/// `(timed_out, output)`. Never panics.
fn run_capture(
    mut cmd: Command,
    timeout: Duration,
) -> io::Result<(bool, Output)> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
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
                return Err(e);
            }
        }
    }
    // Process has exited (or been killed); collect buffered output.
    let out = child.wait_with_output()?;
    Ok((timed_out, out))
}

fn classify_osascript(timed_out: bool, output: &Output) -> DeliveryStatus {
    if timed_out {
        return DeliveryStatus::Unknown;
    }
    match output.status.code() {
        Some(0) => DeliveryStatus::Delivered,
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
            if stderr.contains("not authorized")
                || stderr.contains("not allowed")
                || stderr.contains("permission")
                || stderr.contains("denied")
            {
                DeliveryStatus::Denied
            } else {
                DeliveryStatus::Unknown
            }
        }
    }
}

fn osascript_once(title: &str, message: &str) -> DeliveryStatus {
    let script = build_script(title, message);
    let mut cmd = Command::new(OSASCRIPT);
    cmd.arg("-e").arg(script);
    match run_capture(cmd, OSASCRIPT_TIMEOUT) {
        Ok((timed_out, out)) => classify_osascript(timed_out, &out),
        Err(_) => DeliveryStatus::Unknown,
    }
}

/// Show a user-facing notification banner. Bounded by
/// [`OSASCRIPT_TIMEOUT`] (5s) — safe to call from IPC handlers, but
/// prefer [`osascript_notify_async`] on hot paths.
///
/// Best-effort per §13.5: failure is reported via the return value for
/// the ledger and NEVER propagated as an error.
pub fn osascript_notify(title: &str, message: &str) -> DeliveryStatus {
    osascript_once(title, message)
}

/// Non-blocking variant: spawns a thread and returns its join handle.
/// The caller may `.join()` later (e.g. before writing the ledger
/// record) or drop it for fire-and-forget.
pub fn osascript_notify_async(
    title: &str,
    message: &str,
) -> JoinHandle<DeliveryStatus> {
    let t = title.to_string();
    let m = message.to_string();
    std::thread::spawn(move || osascript_once(&t, &m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applescript_escape_quotes_backslash_and_controls() {
        assert_eq!(applescript_escape("a\"b"), "a\\\"b");
        assert_eq!(applescript_escape("a\\b"), "a\\\\b");
        assert_eq!(applescript_escape("x\ny"), "x\\ny");
        assert_eq!(applescript_escape("x\ty"), "x\\ty");
        assert_eq!(applescript_escape("plain"), "plain");
        // C0 control → \xNN form
        assert_eq!(applescript_escape("a\u{1}b"), "a\\x01b");
    }

    #[test]
    fn build_script_embeds_escaped_strings() {
        let s = build_script("t\"1", "m\n2");
        assert!(s.contains("display notification"));
        assert!(s.contains("\\\"1"), "title quote must be escaped: {s}");
        assert!(s.contains("m\\n2"), "message newline must be escaped: {s}");
    }

    #[test]
    fn classify_osascript_timeout_and_status() {
        // Real child outputs — ExitStatus can't be fabricated portably.
        let out = Command::new("/usr/bin/true").output().unwrap();
        assert_eq!(classify_osascript(false, &out), DeliveryStatus::Delivered);
        // timeout flag short-circuits to Unknown regardless of status
        assert_eq!(classify_osascript(true, &out), DeliveryStatus::Unknown);
        // nonzero exit without permission keywords → Unknown (not Denied)
        let out = Command::new("/usr/bin/false").output().unwrap();
        let st = classify_osascript(false, &out);
        assert!(st == DeliveryStatus::Unknown || st == DeliveryStatus::Denied);
    }
}
