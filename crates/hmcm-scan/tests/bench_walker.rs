// Fixtures use spec-shaped structs and explicit field setup.
#![allow(clippy::field_reassign_with_default, clippy::type_complexity)]

//! Bench: walker throughput on a synthetic ~1M-entry tree (bead kj5.1,
//! measurement 1; spec S32 "walker throughput 1M files", S36 "Walker
//! throughput ≥50k entries/sec warm", S49 `fixtures/fs/deep_tree` scaled
//! up, §23.2 getattrlistbulk batching).
//!
//! GATED: `#[ignore]` + `HMCM_BENCH=1`. NEVER runs in default CI —
//! timings are machine-dependent. Run:
//!
//! ```sh
//! HMCM_BENCH=1 cargo test -p hmcm-scan --test bench_walker -- --ignored --nocapture
//! ```
//!
//! Tree: `build_synthetic_tree` under `<workspace>/target/bench-trees/
//! walker-1m` — persistent across runs (marker-file reuse); regenerate
//! with `HMCM_BENCH_REBUILD=1`. Override size via
//! `HMCM_BENCH_WALKER_FILES` (default 1_000_000) and fanout via
//! `HMCM_BENCH_WALKER_FANOUT` (default 32).
//!
//! Measured via `hmcm_scan::walker::scan_root` on the REAL filesystem
//! through `hmcm_macos::MacOsPal` — the production getattrlistbulk /
//! fd-relative path, not FakeFs. A `CountingFs` wrapper records
//! `bulk_entries` calls vs entries returned (batch efficiency) and open
//! patterns come from `WalkStats` (dirs_opened, fd_peak).
//!
//! Bounds are LOOSE order-of-magnitude guards (default ≥10k entries/sec;
//! spec target 50k is recorded as a metric, not asserted — S32: "assert
//! only loose bounds … to catch order-of-magnitude regressions").
//!
//! HARD RULE: scans ONLY the synthetic tree this bench created under
//! target/bench-trees — never a user directory.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use hmcm_core::clock::SystemClock;
use hmcm_core::error::HmcmError;
use hmcm_core::traits::{
    BulkEntry, Fd, FsOps, OpenFlags, RenameFlags, SharedFd, StatFs, UnlinkFlags,
};
use hmcm_core::types::FsMeta;
use hmcm_macos::pal::MacOsPal;
use hmcm_scan::walker::scan_root;
use hmcm_scan::walkfd::WalkConfig;
use hmcm_testkit::benchutil::{
    bench_enabled, build_synthetic_tree, env_u64, persistent_tree_path, sample_rss_bytes,
    BenchReport, BenchTimer, TreeStats,
};

/// FsOps wrapper counting bulk-enumeration batch efficiency.
struct CountingFs {
    inner: Arc<dyn FsOps>,
    bulk_calls: AtomicU64,
    bulk_entries: AtomicU64,
    open_dir_at_calls: AtomicU64,
    stat_at_calls: AtomicU64,
}

impl CountingFs {
    fn new(inner: Arc<dyn FsOps>) -> Self {
        CountingFs {
            inner,
            bulk_calls: AtomicU64::new(0),
            bulk_entries: AtomicU64::new(0),
            open_dir_at_calls: AtomicU64::new(0),
            stat_at_calls: AtomicU64::new(0),
        }
    }
}

impl FsOps for CountingFs {
    fn open_dir_pinned(&self, canon: &Path) -> Result<SharedFd, HmcmError> {
        self.inner.open_dir_pinned(canon)
    }
    fn open_dir_at(&self, dir: &dyn Fd, name: &OsStr) -> Result<SharedFd, HmcmError> {
        self.open_dir_at_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.open_dir_at(dir, name)
    }
    fn open_file_at(
        &self,
        dir: Option<&dyn Fd>,
        path: &Path,
        flags: OpenFlags,
    ) -> Result<SharedFd, HmcmError> {
        self.inner.open_file_at(dir, path, flags)
    }
    fn bulk_entries(&self, dir: &dyn Fd, max: usize) -> Result<Vec<BulkEntry>, HmcmError> {
        self.bulk_calls.fetch_add(1, Ordering::Relaxed);
        let v = self.inner.bulk_entries(dir, max)?;
        self.bulk_entries
            .fetch_add(v.len() as u64, Ordering::Relaxed);
        Ok(v)
    }
    fn stat_at(&self, dir: Option<&dyn Fd>, name: &OsStr) -> Result<Option<FsMeta>, HmcmError> {
        self.stat_at_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.stat_at(dir, name)
    }
    fn stat_path(&self, path: &Path) -> Result<Option<FsMeta>, HmcmError> {
        self.inner.stat_path(path)
    }
    fn unlink_at(&self, dir: &dyn Fd, name: &OsStr, flags: UnlinkFlags) -> Result<(), HmcmError> {
        self.inner.unlink_at(dir, name, flags)
    }
    fn rename_atx(
        &self,
        src_dir: &dyn Fd,
        src_name: &OsStr,
        dst_dir: &dyn Fd,
        dst_name: &OsStr,
        flags: RenameFlags,
    ) -> Result<(), HmcmError> {
        self.inner
            .rename_atx(src_dir, src_name, dst_dir, dst_name, flags)
    }
    fn fullfsync_file(&self, file: &dyn Fd) -> Result<(), HmcmError> {
        self.inner.fullfsync_file(file)
    }
    fn fullfsync_dir(&self, dir: &dyn Fd) -> Result<(), HmcmError> {
        self.inner.fullfsync_dir(dir)
    }
    fn write_at(&self, file: &dyn Fd, buf: &[u8]) -> Result<usize, HmcmError> {
        self.inner.write_at(file, buf)
    }
    fn read_at(&self, file: &dyn Fd, buf: &mut [u8]) -> Result<usize, HmcmError> {
        self.inner.read_at(file, buf)
    }
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, HmcmError> {
        self.inner.canonicalize(path)
    }
    fn statfs(&self, path: &Path) -> Result<StatFs, HmcmError> {
        self.inner.statfs(path)
    }
    fn exists_lstat(&self, path: &Path) -> Result<bool, HmcmError> {
        self.inner.exists_lstat(path)
    }
    fn caps(&self) -> hmcm_core::volume::FsCaps {
        self.inner.caps()
    }
    fn probe_caps(&self) -> Result<hmcm_core::volume::FsCaps, HmcmError> {
        self.inner.probe_caps()
    }
}

fn emit_tree_stats(report: &mut BenchReport, st: &TreeStats) {
    report.metric_json(
        "tree_gen",
        serde_json::json!({
            "reused": st.reused,
            "dirs": st.dirs_created,
            "files": st.files_created,
            "entries": st.entries_created,
            "gen_elapsed_ms": st.elapsed_ms,
        }),
    );
}

#[test]
#[ignore = "bench: machine-dependent, run with HMCM_BENCH=1"]
fn walker_throughput_1m_files() {
    if !bench_enabled() {
        eprintln!("bench_walker: set HMCM_BENCH=1 to run (skipping)");
        return;
    }

    // ---- knobs -----------------------------------------------------------
    let target_entries = env_u64("HMCM_BENCH_WALKER_FILES", 1_000_000);
    let fanout = env_u64("HMCM_BENCH_WALKER_FANOUT", 32) as u32;
    // Loose order-of-magnitude floor (S32); spec target 50k is reported.
    let min_eps = env_u64("HMCM_BENCH_MIN_EPS", 10_000);
    let warmups = env_u64("HMCM_BENCH_WALKER_WARMUP", 1);
    let tree_root = hmcm_testkit::benchutil::env_path("HMCM_BENCH_WALKER_TREE")
        .unwrap_or_else(|| persistent_tree_path("walker-1m"));

    let mut report = BenchReport::new("walker-throughput");
    report.meta.env_notes = vec![
        format!("target_entries={target_entries}"),
        format!("fanout={fanout}"),
        format!("min_entries_per_sec={min_eps}"),
        format!("spec_target_entries_per_sec=50000"),
        format!("tree={}", tree_root.display()),
    ];

    // ---- fixture (synthetic only — target/bench-trees) -------------------
    let gen = BenchTimer::start();
    let tree =
        build_synthetic_tree(&tree_root, target_entries, fanout).expect("synthetic tree build");
    emit_tree_stats(&mut report, &tree);
    report.metric("tree_gen_elapsed_s", gen.elapsed().as_secs_f64(), "s");
    if tree.reused {
        report.note("tree reused from previous run (marker match)");
    }
    let entries_actual = if tree.entries_created > 0 {
        tree.entries_created
    } else {
        target_entries
    };

    // ---- PAL + counting wrapper ------------------------------------------
    let pal = MacOsPal::new();
    let fs = Arc::new(CountingFs::new(pal.fs.clone()));
    let clock = SystemClock::new();
    let mut cfg = WalkConfig::default();
    cfg.collect_proc_refs = false; // isolate walker cost — no proc sweep
    cfg.max_entries_total = target_entries.saturating_mul(2).max(2_000_000);

    // ---- warmup ------------------------------------------------------------
    for _ in 0..warmups {
        let _ = scan_root(
            fs.as_ref() as &dyn FsOps,
            Some(pal.vol.as_ref()),
            None,
            &tree_root,
            &cfg,
            &clock,
        )
        .expect("warmup scan");
    }

    // ---- measured run ------------------------------------------------------
    let rss_before = sample_rss_bytes();
    let timer = BenchTimer::start();
    let res = scan_root(
        fs.as_ref() as &dyn FsOps,
        Some(pal.vol.as_ref()),
        None,
        &tree_root,
        &cfg,
        &clock,
    )
    .expect("bench scan");
    let elapsed = timer.elapsed();
    let rss_after = sample_rss_bytes();

    // ---- metrics -----------------------------------------------------------
    let secs = elapsed.as_secs_f64().max(1e-9);
    let entries = res.stats.entries_seen as f64;
    let eps = entries / secs;
    let bulk_calls = fs.bulk_calls.load(Ordering::Relaxed) as f64;
    let bulk_entries = fs.bulk_entries.load(Ordering::Relaxed) as f64;
    let entries_per_bulk = if bulk_calls > 0.0 {
        bulk_entries / bulk_calls
    } else {
        0.0
    };

    report.metric("entries_seen", entries, "entries");
    report.metric("entries_per_sec", eps, "entries/s");
    report.metric("spec_target_entries_per_sec", 50_000.0, "entries/s");
    report.metric("elapsed_s", secs, "s");
    report.metric("dirs_opened", res.stats.dirs_opened as f64, "dirs");
    report.metric("fd_peak", res.stats.fd_peak as f64, "fds");
    report.metric("fd_budget", cfg.fd_budget as f64, "fds");
    report.metric("scan_errors", res.stats.scan_errors as f64, "count");
    report.metric("fd_escapes", res.stats.fd_escapes as f64, "count");
    report.metric(
        "budget_skipped_dirs",
        res.stats.budget_skipped_dirs as f64,
        "dirs",
    );
    report.metric("events", res.events.len() as f64, "count");
    report.metric("candidates", res.candidates.len() as f64, "count");
    report.metric("bulk_entries_calls", bulk_calls, "calls");
    report.metric("bulk_entries_returned", bulk_entries, "entries");
    report.metric("entries_per_bulk_call", entries_per_bulk, "entries/call");
    report.note(
        "entries_per_bulk_call counts FsOps::bulk_entries calls; the PAL \
         issues one extra EOF-probe getattrlistbulk per directory, so \
         syscall-level batch efficiency is roughly 2x this number of \
         entries per real batch on small dirs",
    );
    report.metric(
        "open_dir_at_calls",
        fs.open_dir_at_calls.load(Ordering::Relaxed) as f64,
        "calls",
    );
    report.metric(
        "stat_at_calls",
        fs.stat_at_calls.load(Ordering::Relaxed) as f64,
        "calls",
    );
    report.metric("walk_elapsed_ms", elapsed.as_millis() as f64, "ms");
    if let Some(r) = rss_before {
        report.metric("rss_before_bytes", r as f64, "bytes");
    }
    if let Some(r) = rss_after {
        report.metric("rss_after_bytes", r as f64, "bytes");
    }
    report.metric_json(
        "stop_reason",
        serde_json::json!(res.stats.stop.map(|b| format!("{b:?}"))),
    );

    // ---- bounds (LOOSE) -----------------------------------------------------
    // Order-of-magnitude guard: must not collapse vs spec target.
    report.bound("entries_per_sec_floor", eps, Some(min_eps as f64), None);
    // Walk should complete the whole synthetic tree (no budget stop).
    let completed = res.stats.stop.is_none()
        && res.stats.entries_seen >= entries_actual.saturating_sub(entries_actual / 100);
    report.bound(
        "walk_completed_tree",
        if completed { 1.0 } else { 0.0 },
        Some(1.0),
        Some(1.0),
    );
    // fd discipline: peak within budget, escapes/errors ~zero.
    report.bound(
        "fd_peak_within_budget",
        res.stats.fd_peak as f64,
        None,
        Some(cfg.fd_budget as f64),
    );
    report.bound(
        "scan_errors_negligible",
        res.stats.scan_errors as f64,
        Some(0.0),
        Some((entries_actual / 1000).max(1) as f64),
    );

    let path = report.write_default().expect("bench report write");
    eprintln!("bench_walker report: {}", path.display());
    eprintln!(
        "walker: {} entries in {:.1}s = {:.0} entries/s (spec target 50k, floor {}k); \
         dirs_opened={} fd_peak={} bulk_calls={} ({:.1} entries/call)",
        res.stats.entries_seen,
        secs,
        eps,
        min_eps / 1000,
        res.stats.dirs_opened,
        res.stats.fd_peak,
        bulk_calls as u64,
        entries_per_bulk,
    );

    assert!(
        eps >= min_eps as f64,
        "walker throughput {eps:.0} eps below floor {min_eps}"
    );
    assert!(
        completed,
        "walk did not complete the synthetic tree: stop={:?}",
        res.stats.stop
    );
    assert!(res.stats.fd_peak as usize <= cfg.fd_budget);
    assert!(report.bounds_pass(), "bound check failed — see report");
}
