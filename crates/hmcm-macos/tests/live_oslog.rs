//! Live unified-log probe (bead yrl). Gated exactly like the other
//! live_macos tests: `#[ignore]` AND `HMCM_LIVE_MACOS=1`. Emits one
//! diagnostic line; verify with:
//! `log show --predicate 'subsystem == "ai.hmcm.daemon" AND category == "diagnostics"' --info`
//! Never runs in CI.

#![cfg(target_os = "macos")]

#[test]
#[ignore = "live macOS FFI: HMCM_LIVE_MACOS=1 cargo test -- --ignored"]
fn diag_event_reaches_os_log() {
    if std::env::var("HMCM_LIVE_MACOS").as_deref() != Ok("1") {
        eprintln!("skip: set HMCM_LIVE_MACOS=1 to run live os_log tests");
        return;
    }
    assert!(
        hmcm_macos::notify::os_log_bridge_available(),
        "os_log C bridge did not link (build.rs fallback) — see notify module docs"
    );
    hmcm_macos::notify::diag::boot_stage("live_probe");
    hmcm_macos::notify::diag::heartbeat(0, 0, false);
}
