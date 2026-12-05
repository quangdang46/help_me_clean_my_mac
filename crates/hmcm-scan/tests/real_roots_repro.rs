//! Real-roots repro harness (macOS, manual): runs `scan_root` through the
//! REAL `MacOsPal` with `collect_proc_refs: true` — the same path the
//! daemon's `scan_cycle` takes — against live user roots. Used to
//! reproduce the soak daemon's wedged `openat` on real hardware.
//!
//! Run one root at a time (wedges are per-root):
//!   HMCM_REPRO_ROOT="$HOME/Library/Caches" \
//!     cargo test -p hmcm-scan --test real_roots_repro -- --ignored --nocapture

#![cfg(target_os = "macos")]

use std::path::PathBuf;
use std::time::Instant;

use hmcm_core::clock::SystemClock;
use hmcm_macos::pal::MacOsPal;
use hmcm_scan::walker::scan_root;
use hmcm_scan::walkfd::WalkConfig;

#[test]
#[ignore = "manual real-roots repro — set HMCM_REPRO_ROOT"]
fn repro_real_root() {
    let root = std::env::var("HMCM_REPRO_ROOT").expect("set HMCM_REPRO_ROOT");
    let pal = MacOsPal::new();
    let mut cfg = WalkConfig {
        collect_proc_refs: true,
        ..Default::default()
    };
    if let Ok(ex) = std::env::var("HMCM_REPRO_EXCLUDE") {
        cfg.exclude_paths = vec![PathBuf::from(ex)];
    }
    eprintln!("repro: scanning {root} (collect_proc_refs=true)");
    let t = Instant::now();
    let res = scan_root(
        pal.fs.as_ref(),
        Some(pal.vol.as_ref()),
        Some(pal.proc.as_ref()),
        &PathBuf::from(&root),
        &cfg,
        &SystemClock::new(),
    );
    eprintln!(
        "repro: done in {:?} -> {:?}",
        t.elapsed(),
        res.map(|r| r.stats.entries_seen)
    );
}
