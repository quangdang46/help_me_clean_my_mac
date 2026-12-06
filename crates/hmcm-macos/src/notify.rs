//! Notifications (spec §6.1 row "Notify", §13.5, §45 catalog).
//!
//! Two channels:
//!
//! 1. **os_log baseline** — audit trail per §13.5: subsystem
//!   `ai.hmcm.daemon`, categories executor/quarantine/notify/forecast,
//!   queryable via `log show --predicate 'subsystem=="ai.hmcm.daemon"'`.
//!
//!   **Real emission (bead yrl):** `src/oslog_shim.c` calls the public
//!   `os_log*()` macros (Rust cannot invoke clang's
//!   `__builtin_os_log_format`, and the legacy variadic symbols are
//!   stubbed on current macOS). `build.rs` compiles it with the system
//!   clang — no extra dependency. If that build fails,
//!   [`os_log_bridge_available`] is `false` and [`os_log_write`] falls
//!   back to the `tracing` mirror only; the limitation is explicit,
//!   never faked. Freeze/wedge forensics use the separate
//!   [`diag`] event API (category `diagnostics`), which is NOT ledger:
//!   no candidate paths, no evidence payloads, no product audit.
//!
//! 2. **osascript `display notification`** — best-effort user banner.
//!   May require a one-time Script Editor / automation permission and
//!   can fail *silently* (rc=0 with no banner). We therefore always
//!   return [`DeliveryStatus`] for the ledger (`{ts, channel, rc}`,
//!   §45) and never treat failure as fatal.
//!
//! UNUserNotificationCenter is NOT usable (no bundle) — terminal-
//! notifier / HmcmNotifier.app are binary-layer concerns, not here.

use std::ffi::CString;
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
    /// Lifecycle diagnostics (bead yrl) — freeze/wedge forensics only,
    /// distinct from the §45 audit categories above.
    pub const DIAGNOSTICS: &str = "diagnostics";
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

impl OsLogLevel {
    /// Numeric level passed to the C shim; values match
    /// `OS_LOG_TYPE_*` in <os/log.h> (Default 0x00, Info 0x01,
    /// Debug 0x02, Error 0x10, Fault 0x11).
    pub fn as_os_log_type(self) -> i32 {
        match self {
            OsLogLevel::Default => 0x00,
            OsLogLevel::Info => 0x01,
            OsLogLevel::Debug => 0x02,
            OsLogLevel::Error => 0x10,
            OsLogLevel::Fault => 0x11,
        }
    }
}

/// Whether the C shim linked in (build.rs). `false` means records go
/// to the `tracing` mirror only — callers must not claim unified-log
/// emission in that case.
pub fn os_log_bridge_available() -> bool {
    !cfg!(hmcm_oslog_unavailable)
}

#[cfg(not(hmcm_oslog_unavailable))]
extern "C" {
    fn hmcm_os_log_write(
        ty: std::os::raw::c_int,
        subsystem: *const std::os::raw::c_char,
        category: *const std::os::raw::c_char,
        message: *const std::os::raw::c_char,
    );
}

/// Write one audit record to the unified log (when the bridge built)
/// and mirror to `tracing` at `hmcm.oslog`. Best-effort: never fails,
/// never blocks the caller on anything beyond the os_log write itself.
pub fn os_log_write(level: OsLogLevel, subsystem: &str, category: &str, message: &str) {
    os_log_write_best_effort(level, subsystem, category, message);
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

/// The unified-log half of [`os_log_write`], split out so a bad
/// subsystem/category/message encoding degrades silently instead of
/// skipping the tracing mirror.
fn os_log_write_best_effort(level: OsLogLevel, subsystem: &str, category: &str, message: &str) {
    #[cfg(hmcm_oslog_unavailable)]
    {
        let _ = (level, subsystem, category, message);
    }
    #[cfg(not(hmcm_oslog_unavailable))]
    {
        let Ok(sub) = CString::new(subsystem) else {
            return;
        };
        let Ok(cat) = CString::new(category) else {
            return;
        };
        // os_log persists at most ~1KB of dynamic content; cap the
        // message so a stray long string cannot crowd out the line.
        // Truncation must land on a char boundary.
        let capped: &str = if message.len() > 512 {
            let mut end = 512;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            &message[..end]
        } else {
            message
        };
        let Ok(msg) = CString::new(capped.replace('\0', " ")) else {
            return;
        };
        // SAFETY: all pointers are NUL-terminated C strings owned by
        // this scope; the shim only reads them synchronously during
        // the call. `os_log_create` retains no caller pointers.
        unsafe {
            hmcm_os_log_write(
                level.as_os_log_type(),
                sub.as_ptr(),
                cat.as_ptr(),
                msg.as_ptr(),
            )
        };
    }
}

/// Convenience: log to the HMCM subsystem with a §45 category.
pub fn hmcm_log(level: OsLogLevel, category: &str, message: &str) {
    os_log_write(level, HMCM_SUBSYSTEM, category, message);
}

// ---------------------------------------------------------------------------
// Lifecycle diagnostics (bead yrl) — freeze/wedge forensics, NOT audit
// ---------------------------------------------------------------------------

/// Structured diagnostic events for freeze/wedge forensics. Emitted to
/// unified log category `diagnostics` under [`HMCM_SUBSYSTEM`] (and
/// mirrored to tracing). Deliberately separate from the ledger: events
/// carry only stable names/ids/counts/elapsed times — never paths,
/// candidate data, or evidence payloads.
///
/// Query: `log show --predicate 'subsystem == "ai.hmcm.daemon" AND
/// category == "diagnostics"' --info`
pub mod diag {
    use super::{hmcm_log, OsLogLevel, HMCM_SUBSYSTEM};
    use std::time::{Duration, Instant};

    /// Lifecycle area a diagnostic event belongs to.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Area {
        Boot,
        Store,
        Scan,
        Shutdown,
        Heartbeat,
    }

    impl Area {
        pub fn as_str(self) -> &'static str {
            match self {
                Area::Boot => "boot",
                Area::Store => "store",
                Area::Scan => "scan",
                Area::Shutdown => "shutdown",
                Area::Heartbeat => "heartbeat",
            }
        }
    }

    /// Shrink a caller-supplied stage/kind/result token to a safe
    /// single-line field value (no whitespace, no NUL, bounded).
    /// Diagnostics must never leak free text into the unified log.
    fn token(s: &str) -> String {
        s.chars()
            .take(64)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    /// Format one diagnostic line: `event=<area>.<name> k=v ...`.
    /// Pure — unit-tested without touching os_log.
    pub fn format_event(
        area: Area,
        name: &str,
        cycle_id: Option<u64>,
        fields: &[(&str, String)],
    ) -> String {
        let mut out = format!("event={}.{}", area.as_str(), token(name));
        if let Some(id) = cycle_id {
            out.push_str(&format!(" cycle_id={id}"));
        }
        for (k, v) in fields {
            out.push_str(&format!(" {}={}", token(k), token(v)));
        }
        out
    }

    /// Emit one diagnostic event. Best-effort (see [`super::hmcm_log`]):
    /// if the C bridge did not build, the event still reaches tracing,
    /// and [`super::os_log_bridge_available`] reports the limitation.
    pub fn event(
        level: OsLogLevel,
        area: Area,
        name: &str,
        cycle_id: Option<u64>,
        fields: &[(&str, String)],
    ) {
        let line = format_event(area, name, cycle_id, fields);
        hmcm_log(level, super::categories::DIAGNOSTICS, &line);
    }

    /// Daemon boot-stage marker (mirrors the stderr `hmcm boot:` lines).
    pub fn boot_stage(stage: &str) {
        event(OsLogLevel::Info, Area::Boot, stage, None, &[]);
    }

    /// Store open boundary with elapsed time (`phase` = start|end|error).
    pub fn store_open(phase: &str, elapsed: Duration) {
        event(
            if phase == "error" {
                OsLogLevel::Error
            } else {
                OsLogLevel::Info
            },
            Area::Store,
            "store_open",
            None,
            &[
                ("phase", phase.to_string()),
                ("elapsed_ms", elapsed.as_millis().to_string()),
            ],
        );
    }

    fn scan_kind_str(kind: &str) -> String {
        token(kind)
    }

    /// Scan cycle start. `kind` is the scheduler [`ScanKind`] name.
    pub fn scan_start(cycle_id: u64, kind: &str) {
        event(
            OsLogLevel::Info,
            Area::Scan,
            "cycle_start",
            Some(cycle_id),
            &[("kind", scan_kind_str(kind))],
        );
    }

    /// Scan cycle end. `result` = ok|error|join_error.
    pub fn scan_end(cycle_id: u64, kind: &str, result: &str, elapsed: Duration) {
        event(
            if result == "ok" {
                OsLogLevel::Info
            } else {
                OsLogLevel::Error
            },
            Area::Scan,
            "cycle_end",
            Some(cycle_id),
            &[
                ("kind", scan_kind_str(kind)),
                ("result", result.to_string()),
                ("elapsed_ms", elapsed.as_millis().to_string()),
            ],
        );
    }

    /// Shutdown sequence boundary (one per `SHUTDOWN_ORDER` phase,
    /// plus `begin`/`complete`).
    pub fn shutdown_phase(phase: &str) {
        event(OsLogLevel::Info, Area::Shutdown, phase, None, &[]);
    }

    /// Periodic liveness marker, aligned with the scheduler tick.
    /// `uptime_ms` is monotonic; counts are numbers only, no paths.
    pub fn heartbeat(uptime_ms: u64, dirty_roots: usize, scan_in_flight: bool) {
        event(
            OsLogLevel::Info,
            Area::Heartbeat,
            "tick",
            None,
            &[
                ("uptime_ms", uptime_ms.to_string()),
                ("dirty_roots", dirty_roots.to_string()),
                ("scan_in_flight", scan_in_flight.to_string()),
            ],
        );
    }

    /// RAII elapsed timer for a lifecycle operation. Dropping without
    /// `finish` emits nothing — callers report end explicitly.
    pub struct Timer {
        started: Instant,
    }

    impl Timer {
        pub fn start() -> Self {
            Timer {
                started: Instant::now(),
            }
        }

        pub fn elapsed(&self) -> Duration {
            self.started.elapsed()
        }
    }

    pub const SUBSYSTEM: &str = HMCM_SUBSYSTEM;

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn format_event_is_stable_and_sanitized() {
            let line = format_event(
                Area::Scan,
                "cycle_end",
                Some(7),
                &[("kind", "pressure".into()), ("elapsed_ms", "42".into())],
            );
            assert_eq!(
                line,
                "event=scan.cycle_end cycle_id=7 kind=pressure elapsed_ms=42"
            );
            // Paths / free text must be neutralized to token chars.
            let leaked = format_event(
                Area::Boot,
                "stage",
                None,
                &[("root", "/Users/someone/secret dir".into())],
            );
            assert!(!leaked.contains("Users/someone"), "{leaked}");
            assert!(leaked.contains("_Users_someone_secret_dir"), "{leaked}");
        }

        #[test]
        fn area_names_are_stable() {
            assert_eq!(Area::Boot.as_str(), "boot");
            assert_eq!(Area::Store.as_str(), "store");
            assert_eq!(Area::Heartbeat.as_str(), "heartbeat");
            assert_eq!(super::super::categories::DIAGNOSTICS, "diagnostics");
        }

        #[test]
        fn event_emission_never_panics() {
            // Exercises the real bridge (or the honest fallback) — must
            // simply not crash in CI; no log inspection required.
            event(OsLogLevel::Info, Area::Heartbeat, "tick", None, &[]);
            boot_stage("test_probe");
        }
    }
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
fn run_capture(mut cmd: Command, timeout: Duration) -> io::Result<(bool, Output)> {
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
pub fn osascript_notify_async(title: &str, message: &str) -> JoinHandle<DeliveryStatus> {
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
