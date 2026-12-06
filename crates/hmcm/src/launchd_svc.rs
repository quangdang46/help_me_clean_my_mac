//! launchd service management (bead 7ob, spec §13.4/§40).
//!
//! Two research-corrected gotchas baked in (v1 bugs):
//!
//! 1. `KeepAlive={SuccessfulExit:false}` does NOT mean "always run" —
//!    the plist uses bare `<key>KeepAlive</key><true/>`. Because
//!    KeepAlive=true respawns on ANY exit, the daemon's shutdown path
//!    MUST `launchctl bootout gui/$(id -u)/ai.hmcm.daemon` itself —
//!    plain `exit(0)` would trigger an immediate unwanted respawn.
//! 2. launchd does NOT expand `~` in plist strings — every path written
//!    here is ABSOLUTE, with `$HOME` substituted at install time by the
//!    caller ([`PlistContext::from_env`]).
//!
//! Full plist key set per §40: Label=ai.hmcm.daemon (unified — one
//! binary `hmcm`, S1 fix #12), ProgramArguments=[abs hmcm, "daemon"],
//! RunAtLoad, KeepAlive=true, ThrottleInterval=10, ExitTimeOut=35
//! (MUST exceed shutdown_timeout_secs=30 — edge #88), Nice=10,
//! LowPriorityIO, ProcessType=Background,
//! StandardOut/ErrPath → ~/Library/Logs/hmcm/ absolute,
//! EnvironmentVariables.HMCM_DATA_ROOT absolute,
//! SoftResourceLimits.NumberOfFiles=4096.

use std::path::{Path, PathBuf};

use hmcm_macos::launchd::{self, LaunchctlOutput};
use serde_json::{json, Value};

/// Daemon label (§13.4 unified naming).
pub const LABEL: &str = launchd::DAEMON_LABEL; // "ai.hmcm.daemon"

/// `ExitTimeOut` must exceed `shutdown_timeout_secs` (30) with margin —
/// edge case #88: shorter ⇒ launchd SIGKILLs mid-drain.
pub const EXIT_TIMEOUT_SECS: u32 = 35;
pub const SHUTDOWN_TIMEOUT_SECS: u32 = 30;
pub const THROTTLE_INTERVAL_SECS: u32 = 10;
pub const NICE: i32 = 10;
pub const NUMBER_OF_FILES: u32 = 4096;

/// Everything needed to render the plist with absolute paths.
#[derive(Clone, Debug)]
pub struct PlistContext {
    /// Absolute path to the `hmcm` binary.
    pub program: PathBuf,
    /// Absolute HMCM_DATA_ROOT.
    pub data_root: PathBuf,
    /// Absolute stdout log path.
    pub stdout_log: PathBuf,
    /// Absolute stderr log path.
    pub stderr_log: PathBuf,
}

impl PlistContext {
    /// Build from the environment: `HMCM_DATA_ROOT` (or default),
    /// current exe as program, spec log paths. `$HOME` is already
    /// absolute in `paths::*` — nothing here may contain `~`.
    pub fn from_env() -> Self {
        let program =
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/hmcm"));
        PlistContext {
            program,
            data_root: crate::paths::data_root(),
            stdout_log: crate::paths::stdout_log(),
            stderr_log: crate::paths::stderr_log(),
        }
    }
}

fn xesc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Render the §40 plist XML. Pure — unit-tested for key correctness.
/// Every interpolated path MUST be absolute (asserted).
pub fn plist_xml(ctx: &PlistContext) -> String {
    for (name, p) in [
        ("program", &ctx.program),
        ("data_root", &ctx.data_root),
        ("stdout_log", &ctx.stdout_log),
        ("stderr_log", &ctx.stderr_log),
    ] {
        assert!(
            p.is_absolute(),
            "plist path {name} must be absolute (launchd does not expand ~): {}",
            p.display()
        );
        let s = p.to_string_lossy();
        assert!(
            !s.contains('~'),
            "plist path {name} must not contain '~': {}",
            s
        );
    }
    let prog = xesc(&ctx.program.to_string_lossy());
    let data_root = xesc(&ctx.data_root.to_string_lossy());
    let out = xesc(&ctx.stdout_log.to_string_lossy());
    let err = xesc(&ctx.stderr_log.to_string_lossy());
    format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{prog}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>{THROTTLE_INTERVAL_SECS}</integer>
    <key>ExitTimeOut</key>
    <integer>{EXIT_TIMEOUT_SECS}</integer>
    <key>Nice</key>
    <integer>{NICE}</integer>
    <key>LowPriorityIO</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardOutPath</key>
    <string>{out}</string>
    <key>StandardErrorPath</key>
    <string>{err}</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>HMCM_DATA_ROOT</key>
        <string>{data_root}</string>
    </dict>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>{NUMBER_OF_FILES}</integer>
    </dict>
</dict>
</plist>
"##
    )
}

/// Validate a rendered plist has the mandatory §40 keys (test + doctor aid).
pub fn plist_has_required_keys(xml: &str) -> Vec<String> {
    let mut missing = Vec::new();
    for key in [
        "Label",
        "ProgramArguments",
        "RunAtLoad",
        "KeepAlive",
        "ThrottleInterval",
        "ExitTimeOut",
        "Nice",
        "LowPriorityIO",
        "ProcessType",
        "StandardOutPath",
        "StandardErrorPath",
        "EnvironmentVariables",
        "SoftResourceLimits",
    ] {
        if !xml.contains(&format!("<key>{key}</key>")) {
            missing.push(key.to_string());
        }
    }
    // The two corrected gotchas, asserted structurally:
    if !xml.contains("<key>KeepAlive</key>\n    <true/>")
        && !xml.contains("<key>KeepAlive</key>\r\n    <true/>")
        && !xml.contains("<key>KeepAlive</key><true/>")
    {
        missing.push("KeepAlive=true".into());
    }
    if xml.contains("SuccessfulExit") {
        missing.push("FORBIDDEN: KeepAlive SuccessfulExit dict".into());
    }
    missing
}

// ---------------------------------------------------------------------------
// install / uninstall / status
// ---------------------------------------------------------------------------

/// Write the plist to `~/Library/LaunchAgents/ai.hmcm.daemon.plist`
/// (dir created 0700-ish; file 0644 — launchd reads it as the user).
pub fn write_plist(ctx: &PlistContext, dest: &Path) -> std::io::Result<()> {
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let xml = plist_xml(ctx);
    // Atomic-ish: tmp + rename so a crash can't leave a half plist that
    // launchd might load.
    let tmp = dest.with_extension("plist.tmp");
    std::fs::write(&tmp, xml)?;
    std::fs::rename(&tmp, dest)?;
    Ok(())
}

/// Stable install path for the daemon binary: `~/.local/bin/hmcm`.
/// The plist must point here (or at an explicit caller override), never
/// into a `target/` build dir: `cargo clean` would unlink the binary
/// while launchd keeps the old process alive from the unlinked inode,
/// so later installs from `target/release` silently never restart
/// onto the new binary (bead mi99).
fn stable_program_path(home: &Path) -> PathBuf {
    home.join(".local").join("bin").join("hmcm")
}

/// True when any path component is exactly `target` (a cargo build dir).
fn is_build_dir_path(p: &Path) -> bool {
    p.components().any(|c| c.as_os_str() == "target")
}

/// Where install should place/run the binary from. Pure — unit-tested.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ProgramPlan {
    /// `exe` already is the stable path; sign in place.
    InPlace(PathBuf),
    /// Copy `src` to the stable `dst`, then sign/run the copy. Any
    /// non-stable exe takes this branch (build dirs included): one
    /// invariant — the plist only ever points at the stable path.
    Copy { src: PathBuf, dst: PathBuf },
}

fn plan_program(exe: &Path, home: &Path) -> ProgramPlan {
    let stable = stable_program_path(home);
    if exe == stable {
        ProgramPlan::InPlace(exe.to_path_buf())
    } else {
        ProgramPlan::Copy {
            src: exe.to_path_buf(),
            dst: stable,
        }
    }
}

/// Copy `src` to `dst` atomically-ish: write a temp sibling in the same
/// dir, then rename, so a crash mid-copy cannot leave a truncated
/// binary at `dst`. `fs::copy` carries the source permissions over.
fn copy_binary_atomic(src: &Path, dst: &Path) -> Result<(), String> {
    let dir = dst
        .parent()
        .ok_or_else(|| format!("install path {} has no parent dir", dst.display()))?;
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let tmp = dst.with_extension("tmp");
    let copied = std::fs::copy(src, &tmp)
        .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()));
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), dst.display())
    })
}

/// Ad-hoc codesign (bead 541): launchd refuses unsigned binaries.
fn codesign(path: &Path) -> Result<(), String> {
    let out = std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(path)
        .output();
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "codesign failed for {} (exit {}): {}",
            path.display(),
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("codesign spawn failed for {}: {e}", path.display())),
    }
}

/// `hmcm service install` / `hmcm daemon install`:
/// place binary at the stable path (copy unless already there) →
/// codesign it → write plist → `launchctl bootstrap gui/<uid> plist` →
/// verify via `launchctl print` (§40). Returns the verification output.
///
/// Fail closed: a copy or codesign failure aborts BEFORE touching
/// launchd state, so we never bootstrap a job pointing at a missing
/// path or one inside a `target/` build dir (bead mi99).
///
/// GAP(e4h/baz.2): the daemon itself is NOT started here beyond
/// RunAtLoad — bootstrap loads+starts it.
pub fn install(ctx: &PlistContext) -> Result<LaunchctlOutput, String> {
    // ubk: a previous daemon holds daemon.lock through its ENTIRE §40
    // shutdown — exec drain, store flush, and its own final
    // `launchctl bootout`. If we bootstrap while it is still draining,
    // that late bootout kills the fresh job. Wait for process exit
    // (lock release) before touching launchd state.
    let lock_path = crate::paths::lock_path();
    if crate::instance::InstanceLock::is_held(&lock_path) {
        // Nudge launchd to start the shutdown if the job is still loaded;
        // failure is fine — the lock probe below is the real gate.
        let _ = launchd::bootout(&launchd::daemon_target());
        if !wait_instance_release(&lock_path, std::time::Duration::from_secs(45)) {
            return Err("timed out waiting for previous hmcm daemon to exit \
                 (daemon.lock still held after 45s)"
                .to_string());
        }
    }
    // Bead mi99: never let the plist point into a `target/` build dir —
    // a routine `cargo clean` unlinks that binary while launchd keeps
    // the old process alive from the unlinked inode, silently pinning
    // the daemon to stale code. Resolve the effective program path
    // first: copy the running binary to the stable path unless the
    // caller pinned `ctx.program` explicitly (already stable, or a
    // deliberate non-target override), and fail closed before touching
    // launchd state if the copy or codesign fails.
    let exe = std::env::current_exe().map_err(|e| format!("resolve current exe: {e}"))?;
    let home = crate::paths::home_dir();
    let explicit = ctx.program != exe;
    let program = match plan_program(&exe, &home) {
        ProgramPlan::InPlace(p) => p,
        ProgramPlan::Copy { src, dst } => {
            if explicit {
                ctx.program.clone()
            } else {
                copy_binary_atomic(&src, &dst)?;
                dst
            }
        }
    };
    if is_build_dir_path(&program) {
        return Err(format!(
            "refusing to install service pointing at build-dir binary {} \
             (a `cargo clean` would unlink it under launchd); \
             run install from the stable path {}",
            program.display(),
            stable_program_path(&home).display()
        ));
    }
    // Bead 541: launchd refuses unsigned binaries (OS_REASON_CODESIGNING
    // on respawn). Ad-hoc sign the effective binary — the stable copy
    // when we copied, the running exe when already in place, or an
    // explicit override. A codesign failure aborts the install instead
    // of registering a job that launchd will kill on sight.
    // Already-signed binaries are re-signed harmlessly (same identity).
    codesign(&program)?;
    let mut effective = ctx.clone();
    effective.program = program;
    let dest = crate::paths::plist_path();
    write_plist(&effective, &dest).map_err(|e| format!("write plist: {e}"))?;
    launchd::bootstrap(&dest).map_err(|e| format!("launchctl bootstrap: {e}"))?;
    verify_installed()
}

/// Poll the instance flock until released or `timeout` elapses.
/// `true` = released (or never held); `false` = still held at deadline.
fn wait_instance_release(lock_path: &Path, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while crate::instance::InstanceLock::is_held(lock_path) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    true
}

/// `bootout` + remove the plist file. Idempotent: bootout failure with
/// "service not found" is tolerated; plist rm failure surfaces.
pub fn uninstall() -> Result<(), String> {
    let target = launchd::daemon_target();
    match launchd::bootout(&target) {
        Ok(out) if out.success() => {}
        Ok(out) => {
            // Not loaded is fine for uninstall; surface only real errors.
            let s = format!("{}{}", out.stdout, out.stderr).to_lowercase();
            if !(s.contains("no such process")
                || s.contains("could not find")
                || s.contains("not found")
                || s.contains("unknown service"))
            {
                return Err(format!("launchctl bootout: {}", out.stderr.trim()));
            }
        }
        Err(e) => return Err(format!("launchctl bootout: {e}")),
    }
    let dest = crate::paths::plist_path();
    match std::fs::remove_file(&dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("rm plist: {e}")),
    }
}

/// Verify the job is loaded: `launchctl print` must succeed and mention
/// the label. Returns parsed essentials for `status`.
pub fn verify_installed() -> Result<LaunchctlOutput, String> {
    let out =
        launchd::print(&launchd::daemon_target()).map_err(|e| format!("launchctl print: {e}"))?;
    if !out.success() {
        return Err(format!(
            "launchctl print failed (rc={:?}): {}",
            out.code,
            out.stderr.trim()
        ));
    }
    if !out.stdout.contains(LABEL) {
        return Err(format!("launchctl print output missing label {LABEL}"));
    }
    Ok(out)
}

/// Parse `launchctl print gui/<uid>/ai.hmcm.daemon` output into a status
/// object. Pure — unit-tested against fixture text.
///
/// Extracts `state`, `pid`, and last exit code when present. launchctl
/// print formats vary slightly across macOS versions; we scan for
/// `key = value` lines and known keys, never assume positions.
pub fn parse_print_status(stdout: &str) -> Value {
    let mut state = Value::Null;
    let mut pid = Value::Null;
    let mut last_exit = Value::Null;
    for line in stdout.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "state" => state = json!(v.trim_matches('"')),
                "pid" => pid = v.parse::<u64>().map(|n| json!(n)).unwrap_or(Value::Null),
                "last exit code" | "last exit status" => {
                    last_exit = v.parse::<i64>().map(|n| json!(n)).unwrap_or(Value::Null)
                }
                _ => {}
            }
        }
        // Some versions nest under "services" blocks; also catch bare
        // "pid = N" style already handled above.
    }
    json!({
        "label": LABEL,
        "loaded": true,
        "state": state,
        "pid": pid,
        "last_exit_code": last_exit,
    })
}

/// Full `service status`: launchctl state + socket ping (§40: "don't
/// just trust launchctl's reported state — confirm the daemon is
/// actually answering IPC").
///
/// `ping` is injected so tests don't need a live daemon; production
/// passes a closure doing `IpcClient::status()`.
pub async fn status<F, Fut>(ping: F) -> Value
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Value, crate::ipc::IpcError>>,
{
    let launchd_state = match launchd::print(&launchd::daemon_target()) {
        Ok(out) if out.success() => parse_print_status(&out.stdout),
        Ok(out) => json!({
            "label": LABEL,
            "loaded": false,
            "detail": format!("launchctl rc={:?}: {}", out.code, out.stderr.trim()),
        }),
        Err(e) => json!({
            "label": LABEL,
            "loaded": false,
            "detail": format!("launchctl error: {e}"),
        }),
    };

    let ipc = match ping().await {
        Ok(v) => json!({"reachable": true, "status": v}),
        Err(e) => json!({"reachable": false, "error": e.message()}),
    };

    let loaded = launchd_state
        .get("loaded")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reachable = ipc
        .get("reachable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    json!({
        "service": launchd_state,
        "ipc": ipc,
        // Healthy = launchd knows the job AND the socket answers.
        "healthy": loaded && reachable,
        "plist_path": crate::paths::plist_path(),
        "socket_path": crate::paths::socket_path(),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> PlistContext {
        PlistContext {
            program: PathBuf::from("/Users/test/.local/bin/hmcm"),
            data_root: PathBuf::from("/Users/test/Library/Application Support/hmcm"),
            stdout_log: PathBuf::from("/Users/test/Library/Logs/hmcm/stdout.log"),
            stderr_log: PathBuf::from("/Users/test/Library/Logs/hmcm/stderr.log"),
        }
    }

    #[test]
    fn wait_instance_release_free_lock_returns_true() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("daemon.lock");
        assert!(wait_instance_release(
            &lock,
            std::time::Duration::from_millis(50)
        ));
    }

    #[test]
    fn wait_instance_release_held_lock_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("daemon.lock");
        let held = crate::instance::InstanceLock::acquire(&lock).unwrap();
        let start = std::time::Instant::now();
        assert!(!wait_instance_release(
            &lock,
            std::time::Duration::from_millis(600)
        ));
        assert!(start.elapsed() >= std::time::Duration::from_millis(500));
        drop(held);
    }

    #[test]
    fn wait_instance_release_sees_release_mid_wait() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("daemon.lock");
        let held = crate::instance::InstanceLock::acquire(&lock).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            drop(held);
        });
        assert!(wait_instance_release(
            &lock,
            std::time::Duration::from_secs(5)
        ));
        let _ = releaser.join();
    }

    #[test]
    fn plist_contains_all_s40_keys_with_absolute_paths() {
        let xml = plist_xml(&ctx());
        assert!(
            plist_has_required_keys(&xml).is_empty(),
            "missing: {:?}",
            plist_has_required_keys(&xml)
        );
        assert!(xml.contains("<string>ai.hmcm.daemon</string>"));
        assert!(xml.contains("<string>/Users/test/.local/bin/hmcm</string>"));
        assert!(xml.contains("<string>daemon</string>"));
        assert!(xml.contains("<key>HMCM_DATA_ROOT</key>"));
        assert!(xml.contains("<integer>4096</integer>"));
        // No tildes anywhere.
        assert!(!xml.contains('~'));
        // Corrected gotcha #1: bare KeepAlive true, NOT SuccessfulExit dict.
        assert!(!xml.contains("SuccessfulExit"));
        assert!(xml.contains("<key>KeepAlive</key>"));
    }

    #[test]
    #[should_panic(expected = "must be absolute")]
    fn plist_rejects_relative_program_path() {
        let mut c = ctx();
        c.program = PathBuf::from("hmcm");
        let _ = plist_xml(&c);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn exit_timeout_exceeds_shutdown_timeout() {
        // Edge #88 invariant.
        assert!(EXIT_TIMEOUT_SECS > SHUTDOWN_TIMEOUT_SECS);
    }

    #[test]
    fn parse_print_status_extracts_fields() {
        let sample = r#"
        gui/501/ai.hmcm.daemon = {
            active count = 1
            path = /Users/x/Library/LaunchAgents/ai.hmcm.daemon.plist
            state = running
            pid = 4242
            last exit code = 0
        }
        "#;
        let v = parse_print_status(sample);
        assert_eq!(v["loaded"], true);
        assert_eq!(v["state"], "running");
        assert_eq!(v["pid"], 4242);
        assert_eq!(v["last_exit_code"], 0);
    }

    #[test]
    fn parse_print_status_handles_missing_fields() {
        let v = parse_print_status("garbage\nno equals signs");
        assert_eq!(v["loaded"], true);
        assert!(v["pid"].is_null());
    }

    #[test]
    fn plan_copies_build_dir_exe_to_stable_path() {
        let home = Path::new("/Users/test");
        let exe = Path::new("/Users/test/Projects/hmcm/target/release/hmcm");
        assert_eq!(
            plan_program(exe, home),
            ProgramPlan::Copy {
                src: exe.to_path_buf(),
                dst: PathBuf::from("/Users/test/.local/bin/hmcm"),
            }
        );
        assert!(is_build_dir_path(exe));
    }

    #[test]
    fn plan_in_place_when_already_stable() {
        let home = Path::new("/Users/test");
        let exe = Path::new("/Users/test/.local/bin/hmcm");
        assert_eq!(
            plan_program(exe, home),
            ProgramPlan::InPlace(exe.to_path_buf())
        );
        assert!(!is_build_dir_path(exe));
    }

    #[test]
    fn plan_copies_unusual_exe_to_stable_path() {
        // Reasoned choice: any non-stable exe (not just target/ builds)
        // copies to ~/.local/bin/hmcm, keeping one invariant — the
        // plist only ever points at the stable path.
        let home = Path::new("/Users/test");
        let exe = Path::new("/opt/custom/hmcm-1.2.3");
        assert_eq!(
            plan_program(exe, home),
            ProgramPlan::Copy {
                src: exe.to_path_buf(),
                dst: PathBuf::from("/Users/test/.local/bin/hmcm"),
            }
        );
        assert!(!is_build_dir_path(exe));
    }

    #[test]
    fn build_dir_detection_matches_whole_components_only() {
        assert!(is_build_dir_path(Path::new("/x/target/debug/hmcm")));
        assert!(!is_build_dir_path(Path::new("/x/targets/hmcm")));
        assert!(!is_build_dir_path(Path::new("/x/mytarget/hmcm")));
    }

    #[test]
    fn copy_binary_atomic_preserves_permissions_and_contents() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("hmcm");
        std::fs::write(&src, b"fake-binary").unwrap();
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o755)).unwrap();
        let dst = dir.path().join(".local/bin/hmcm");
        copy_binary_atomic(&src, &dst).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"fake-binary");
        assert_eq!(
            std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // No temp sibling left behind.
        assert!(!dir.path().join(".local/bin/hmcm.tmp").exists());
    }

    #[test]
    fn copy_binary_atomic_missing_src_leaves_no_partial_dst() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("bin/hmcm");
        assert!(copy_binary_atomic(&dir.path().join("nope"), &dst).is_err());
        assert!(!dst.exists());
    }

    #[tokio::test]
    async fn status_healthy_requires_launchd_and_ipc() {
        // We can't fake launchctl here; on a dev machine without the
        // service loaded this still exercises the merge logic — healthy
        // must be false when IPC is unreachable.
        let v = status(|| async {
            Err(crate::ipc::IpcError::Transport(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "no daemon",
            )))
        })
        .await;
        assert_eq!(v["healthy"], false);
        assert_eq!(v["ipc"]["reachable"], false);
    }
}
