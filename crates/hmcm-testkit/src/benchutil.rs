//! Bench harness utilities (bead kj5.1, spec S32 "bench" row / S36 budget /
//! S47 thresholds / S49 fixtures).
//!
//! # Gating — HARD RULE
//!
//! Everything here is BENCH-ONLY. Timings are machine-dependent and must
//! NEVER run in default CI test runs:
//!
//! - Bench *test files* (`tests/bench_*.rs` in each crate) are all
//!   `#[ignore]`d AND check [`bench_enabled`] (`HMCM_BENCH=1`) as a second
//!   gate, matching the `HMCM_LIVE_MACOS` convention.
//! - Run them explicitly:
//!   `HMCM_BENCH=1 cargo test -p <crate> --test bench_<name> -- --ignored --nocapture`
//! - The *self-tests* in `tests/benchutil_selftest.rs` DO run under normal
//!   `cargo test` — they only exercise report shape, percentile math,
//!   projection math and tiny tempdir fixtures (no timing assertions).
//!
//! # Hard rule (S32 closing line)
//!
//! No bench or test ever touches real user files. Fixture trees are built
//! under `target/bench-trees/` (synthetic, regenerable) or `tempfile`
//! tempdirs only. The walker bench scans ONLY the synthetic tree it
//! created — never `$HOME` or any user path.

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Env var that unlocks bench tests (second gate after `#[ignore]`).
pub const BENCH_ENV: &str = "HMCM_BENCH";
/// Env var overriding the JSON report output directory.
pub const BENCH_OUT_ENV: &str = "HMCM_BENCH_OUT";
/// Env var overriding the recorded git sha (CI without .git).
pub const BENCH_GIT_SHA_ENV: &str = "HMCM_BENCH_GIT_SHA";

/// True iff `HMCM_BENCH=1` — bench tests must ALSO be `#[ignore]`d.
pub fn bench_enabled() -> bool {
    std::env::var(BENCH_ENV).as_deref() == Ok("1")
}

// ---------------------------------------------------------------------------
// Environment knobs (all optional; defaults documented per bench)
// ---------------------------------------------------------------------------

/// Read a u64 env var, falling back to `default` on unset/parse error.
pub fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Read an f64 env var, falling back to `default` on unset/parse error.
pub fn env_f64(name: &str, default: f64) -> f64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Read a PathBuf env var.
pub fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

// ---------------------------------------------------------------------------
// Workspace / report output
// ---------------------------------------------------------------------------

/// Locate the workspace root: nearest ancestor of this crate's manifest dir
/// whose Cargo.toml contains a `[workspace]` table.
pub fn workspace_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for dir in manifest.ancestors() {
        let toml = dir.join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&toml) {
            if text.contains("[workspace]") {
                return dir.to_path_buf();
            }
        }
    }
    manifest
}

/// Directory bench JSON reports are written to: `HMCM_BENCH_OUT` if set,
/// else `<workspace>/bench-results/`.
pub fn bench_out_dir() -> PathBuf {
    if let Some(p) = env_path(BENCH_OUT_ENV) {
        return p;
    }
    workspace_root().join("bench-results")
}

fn sh(cmd: &str, args: &[&str]) -> Option<String> {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Git sha of the workspace (env override → `git rev-parse` → "unknown").
pub fn git_sha() -> String {
    if let Ok(v) = std::env::var(BENCH_GIT_SHA_ENV) {
        if !v.is_empty() {
            return v;
        }
    }
    let root = workspace_root();
    Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// Hardware model string (`sysctl -n hw.model`, fallback `uname -m`).
pub fn machine_model() -> String {
    sh("sysctl", &["-n", "hw.model"])
        .or_else(|| sh("uname", &["-m"]))
        .unwrap_or_else(|| "unknown".into())
}

/// macOS product version (`sw_vers`), "unknown" elsewhere.
pub fn os_version() -> String {
    sh("sw_vers", &["-productVersion"]).unwrap_or_else(|| "unknown".into())
}

// ---------------------------------------------------------------------------
// Machine-readable report
// ---------------------------------------------------------------------------

/// Run metadata captured once per bench run.
#[derive(Clone, Debug, Serialize)]
pub struct RunMeta {
    /// RFC3339-ish UTC timestamp (millis precision, `Z` suffix).
    pub timestamp_utc: String,
    /// unix millis at report creation.
    pub unix_ms: i64,
    pub git_sha: String,
    pub machine_model: String,
    pub os_version: String,
    pub bench_name: String,
    /// Free-form environment notes (e.g. fixture size overrides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_notes: Vec<String>,
}

impl RunMeta {
    pub fn capture(bench_name: &str) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let ms = now.as_millis() as i64;
        RunMeta {
            timestamp_utc: format_iso8601_utc(ms),
            unix_ms: ms,
            git_sha: git_sha(),
            machine_model: machine_model(),
            os_version: os_version(),
            bench_name: bench_name.to_string(),
            env_notes: Vec::new(),
        }
    }
}

/// Minimal RFC3339 UTC formatter (no chrono dep — wall clock is audit-only
/// here; benches never do TTL math on it).
fn format_iso8601_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // civil-from-days (Howard Hinnant algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!(
        "{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z"
    )
}

/// One named metric value (number or string blob serialized as-is).
#[derive(Clone, Debug, Serialize)]
pub struct Metric {
    pub name: String,
    /// Numeric metrics use `value`; structured metrics use `detail`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

impl Metric {
    pub fn num(name: &str, value: f64, unit: &str) -> Self {
        Metric {
            name: name.into(),
            value: Some(value),
            unit: Some(unit.into()),
            detail: None,
        }
    }
    pub fn text(name: &str, detail: serde_json::Value) -> Self {
        Metric {
            name: name.into(),
            value: None,
            unit: None,
            detail: Some(detail),
        }
    }
}

/// Outcome of one bound assertion — loose, regression-catching only
/// (order-of-magnitude guards, NEVER tight timing bounds; S32/S36).
#[derive(Clone, Debug, Serialize)]
pub struct BoundCheck {
    pub name: String,
    pub actual: f64,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub passed: bool,
}

impl BoundCheck {
    pub fn check(name: &str, actual: f64, min: Option<f64>, max: Option<f64>) -> Self {
        let passed = min.map(|m| actual >= m).unwrap_or(true)
            && max.map(|m| actual <= m).unwrap_or(true);
        BoundCheck {
            name: name.into(),
            actual,
            min,
            max,
            passed,
        }
    }
}

/// Accumulates one bench run and writes a JSON report.
#[derive(Debug)]
pub struct BenchReport {
    pub meta: RunMeta,
    pub metrics: Vec<Metric>,
    pub bounds: Vec<BoundCheck>,
    pub notes: Vec<String>,
}

impl BenchReport {
    pub fn new(bench_name: &str) -> Self {
        BenchReport {
            meta: RunMeta::capture(bench_name),
            metrics: Vec::new(),
            bounds: Vec::new(),
            notes: Vec::new(),
        }
    }

    pub fn metric(&mut self, name: &str, value: f64, unit: &str) -> &mut Self {
        self.metrics.push(Metric::num(name, value, unit));
        self
    }
    pub fn metric_json(&mut self, name: &str, detail: serde_json::Value) -> &mut Self {
        self.metrics.push(Metric::text(name, detail));
        self
    }
    pub fn note(&mut self, s: impl Into<String>) -> &mut Self {
        self.notes.push(s.into());
        self
    }
    pub fn bound(&mut self, name: &str, actual: f64, min: Option<f64>, max: Option<f64>) -> bool {
        let c = BoundCheck::check(name, actual, min, max);
        let ok = c.passed;
        self.bounds.push(c);
        ok
    }

    /// All bound checks passed.
    pub fn bounds_pass(&self) -> bool {
        self.bounds.iter().all(|b| b.passed)
    }

    /// Serialize the full report.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "meta": self.meta,
            "metrics": self.metrics,
            "bounds": self.bounds,
            "notes": self.notes,
        })
    }

    /// Write `<out>/<bench>-<unix_ms>.json` (pretty JSON). Returns the path.
    /// Creates the output dir if needed. IO errors propagate — a bench
    /// that can't record its result should fail loudly.
    pub fn write(&self, out_dir: &Path) -> std::io::Result<PathBuf> {
        std::fs::create_dir_all(out_dir)?;
        let fname = format!("{}-{}.json", self.meta.bench_name, self.meta.unix_ms);
        let path = out_dir.join(fname);
        let text = serde_json::to_string_pretty(&self.to_json())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(&path, text)?;
        Ok(path)
    }

    /// Convenience: write to [`bench_out_dir`].
    pub fn write_default(&self) -> std::io::Result<PathBuf> {
        self.write(&bench_out_dir())
    }
}

// ---------------------------------------------------------------------------
// Latency statistics
// ---------------------------------------------------------------------------

/// Collects duration samples; summarizes to count/mean/pXX/max.
#[derive(Debug, Default)]
pub struct LatencyCollector {
    samples_ms: Vec<f64>,
}

impl LatencyCollector {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn record(&mut self, d: Duration) {
        self.samples_ms.push(d.as_secs_f64() * 1000.0);
    }
    pub fn record_ms(&mut self, ms: f64) {
        self.samples_ms.push(ms);
    }
    pub fn len(&self) -> usize {
        self.samples_ms.len()
    }
    /// (count, mean_ms, p50, p90, p99, max) — pXX via nearest-rank on sorted
    /// samples. Empty input ⇒ all zeros.
    pub fn summary(&self) -> LatencySummary {
        let mut s = self.samples_ms.clone();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n = s.len();
        if n == 0 {
            return LatencySummary::default();
        }
        let mean = s.iter().sum::<f64>() / n as f64;
        LatencySummary {
            count: n,
            mean_ms: mean,
            p50_ms: percentile_sorted(&s, 50.0),
            p90_ms: percentile_sorted(&s, 90.0),
            p99_ms: percentile_sorted(&s, 99.0),
            max_ms: *s.last().unwrap(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct LatencySummary {
    pub count: usize,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

/// Nearest-rank percentile on an already-sorted slice (0..=100).
pub fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let p = p.clamp(0.0, 100.0);
    // nearest-rank: rank = ceil(p/100 * n), 1-based
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

// ---------------------------------------------------------------------------
// RSS sampling (macOS proc_pid_rusage; None off-macOS / on error)
// ---------------------------------------------------------------------------

/// This process's resident set size in bytes (macOS `proc_pid_rusage`).
/// Returns `None` on non-Darwin or syscall failure — callers record the
/// metric as absent rather than failing the bench.
pub fn sample_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::proc_pid_rusage(
                libc::getpid(),
                libc::RUSAGE_INFO_V4,
                &mut ri as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
            )
        };
        if rc == 0 {
            return Some(ri.ri_resident_size);
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

// ---------------------------------------------------------------------------
// S49-style synthetic fixture generation (real FS, tempdir/target only)
// ---------------------------------------------------------------------------

/// Stats from [`build_synthetic_tree`].
#[derive(Clone, Debug, Default, Serialize)]
pub struct TreeStats {
    pub dirs_created: u64,
    pub files_created: u64,
    pub entries_created: u64,
    /// true when an existing matching tree was reused (not rebuilt).
    pub reused: bool,
    pub elapsed_ms: u64,
}

/// Marker file written inside generated trees so re-runs can reuse them.
pub const TREE_MARKER: &str = ".hmcm-bench-tree";

/// Build a synthetic deep/wide tree under `root` on the REAL filesystem —
/// the S49 `fixtures/fs/deep_tree` pattern scaled to bench size (bead kj5.1
/// measurement 1). Deterministic layout: `fanout` entries per directory,
/// ~`target_entries` total, mixed dirs/files/symlinks.
///
/// Reuse: if `root/TREE_MARKER` exists and records the same
/// `(target_entries, fanout)` signature, the tree is reused (`reused=true`).
/// Set `HMCM_BENCH_REBUILD=1` or delete `root` to force regeneration.
///
/// SAFETY: writes ONLY under `root` (caller supplies a tempdir or
/// `target/bench-trees/…` path — never a user directory).
pub fn build_synthetic_tree(
    root: &Path,
    target_entries: u64,
    fanout: u32,
) -> std::io::Result<TreeStats> {
    let start = Instant::now();
    let sig = format!("entries={target_entries} fanout={fanout}");
    let marker = root.join(TREE_MARKER);
    if std::env::var("HMCM_BENCH_REBUILD").as_deref() != Ok("1") {
        if let Ok(existing) = std::fs::read_to_string(&marker) {
            if existing.trim() == sig {
                // count quickly via marker-recorded stats if present
                let mut st = TreeStats {
                    reused: true,
                    ..Default::default()
                };
                if let Ok(s) = std::fs::read_to_string(root.join(".hmcm-bench-stats.json")) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
                        st.dirs_created = v["dirs"].as_u64().unwrap_or(0);
                        st.files_created = v["files"].as_u64().unwrap_or(0);
                        st.entries_created = st.dirs_created + st.files_created;
                    }
                }
                st.elapsed_ms = start.elapsed().as_millis() as u64;
                return Ok(st);
            }
        }
    }

    // Signature mismatch or forced rebuild: wipe ONLY our own generated
    // tree root (caller guarantees it lives under target/bench-trees or a
    // tempdir — never a user directory).
    if root.exists() {
        std::fs::remove_dir_all(root)?;
    }
    std::fs::create_dir_all(root)?;
    let mut stats = TreeStats::default();
    // Breadth-first level-order fill: every ~5th entry is itself a dir
    // (keeps depth ~log_fanout(N)); rest are small files, every 23rd a
    // symlink (walker records, never follows). VecDeque — frontier can
    // reach tens of thousands of dirs at 1M entries.
    let mut pending_dirs: std::collections::VecDeque<PathBuf> =
        vec![root.to_path_buf()].into();
    let mut created = 0u64;
    let mut idx = 0u64;
    while created < target_entries {
        let Some(dir) = pending_dirs.pop_front() else {
            break;
        };
        for _ in 0..fanout {
            if created >= target_entries {
                break;
            }
            idx += 1;
            let name = format!("e{idx:08}");
            let p = dir.join(&name);
            if idx % 23 == 0 {
                // symlink to a sibling name (target may not exist yet —
                // dangling is fine; walker never follows)
                let _ = std::os::unix::fs::symlink(
                    dir.join(format!("e{:08}", idx.saturating_sub(1))),
                    &p,
                );
                stats.entries_created += 1;
                created += 1;
            } else if idx % 5 == 0 {
                std::fs::create_dir(&p)?;
                stats.dirs_created += 1;
                stats.entries_created += 1;
                created += 1;
                pending_dirs.push_back(p);
            } else {
                // empty file — the walker reads attrs, never content
                std::fs::File::create(&p)?;
                stats.files_created += 1;
                stats.entries_created += 1;
                created += 1;
            }
        }
    }

    std::fs::write(&marker, &sig)?;
    let sj = serde_json::json!({
        "dirs": stats.dirs_created,
        "files": stats.files_created,
    });
    let _ = std::fs::write(root.join(".hmcm-bench-stats.json"), sj.to_string());
    stats.elapsed_ms = start.elapsed().as_millis() as u64;
    Ok(stats)
}

/// Persistent bench tree location under the workspace `target/` dir —
/// survives across runs so 1M-file generation happens once.
pub fn persistent_tree_path(name: &str) -> PathBuf {
    workspace_root()
        .join("target")
        .join("bench-trees")
        .join(name)
}

// ---------------------------------------------------------------------------
// Ledger growth projection (S36 "Ledger growth <500MB", §22.1 rotation,
// §47 degrade thresholds)
// ---------------------------------------------------------------------------

/// Spec constants mirrored for projection math (single source of truth is
/// `hmcm_store::ledger::SEGMENT_MAX_BYTES`; duplicated here so testkit does
/// not need store internals — a self-test asserts they stay in sync where
/// the crate graph allows).
pub const PROJ_SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// `self_monitor.ledger_max_bytes` default (§28): 512MB degrade point.
pub const PROJ_LEDGER_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// `ledger_retention_days` default (§22.1/§28): 365.
pub const PROJ_RETENTION_DAYS: u64 = 365;

/// Projected ledger footprint over the retention window.
#[derive(Clone, Debug, Serialize)]
pub struct GrowthProjection {
    pub bytes_per_record: f64,
    pub records_per_day: f64,
    pub bytes_per_day: f64,
    pub retention_days: u64,
    pub raw_bytes_total: f64,
    /// ceil(raw / 64MB) — segment count the rotation logic will produce.
    pub segment_count: u64,
    /// ceil(bytes_per_day / 64MB) — rotation rate.
    pub segments_per_day: f64,
    /// Measured gzip ratio on a real sample (None ⇒ not measured).
    pub gzip_ratio: Option<f64>,
    /// raw_total × ratio when measured, else raw_total (conservative).
    pub est_archived_bytes: f64,
    /// Does the projection stay under `ledger_max_bytes` steady-state?
    /// (Retention archive is cold storage; the LIVE ledger is bounded by
    /// db_gc — this flag reports whether un-gc'd growth would breach.)
    pub exceeds_ledger_max_unarchived: bool,
}

/// Pure projection math — unit-testable without touching the store.
pub fn project_ledger_growth(
    bytes_per_record: f64,
    records_per_day: f64,
    retention_days: u64,
    gzip_ratio: Option<f64>,
) -> GrowthProjection {
    let bytes_per_day = bytes_per_record * records_per_day;
    let raw_total = bytes_per_day * retention_days as f64;
    let segment_count = (raw_total / PROJ_SEGMENT_MAX_BYTES as f64).ceil() as u64;
    let segments_per_day = (bytes_per_day / PROJ_SEGMENT_MAX_BYTES as f64).ceil();
    let est_archived = match gzip_ratio {
        Some(r) if r > 0.0 && r <= 1.0 => raw_total * r,
        _ => raw_total,
    };
    GrowthProjection {
        bytes_per_record,
        records_per_day,
        bytes_per_day,
        retention_days,
        raw_bytes_total: raw_total,
        segment_count,
        segments_per_day,
        gzip_ratio,
        est_archived_bytes: est_archived,
        exceeds_ledger_max_unarchived: raw_total > PROJ_LEDGER_MAX_BYTES as f64,
    }
}

/// Measure gzip-compressed size of a file via the `gzip` CLI (bench-only;
/// returns None when gzip is unavailable — callers fall back to raw size).
pub fn gzip_size_bytes(path: &Path) -> Option<u64> {
    let out = Command::new("gzip")
        .args(["-c", "-9"])
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(out.stdout.len() as u64)
}

/// Compression ratio (compressed/raw) for `path`, or None.
pub fn gzip_ratio(path: &Path) -> Option<f64> {
    let raw = std::fs::metadata(path).ok()?.len();
    if raw == 0 {
        return None;
    }
    let gz = gzip_size_bytes(path)?;
    Some(gz as f64 / raw as f64)
}

// ---------------------------------------------------------------------------
// Timing helper
// ---------------------------------------------------------------------------

/// Wall-clock benchmark timer — bench code ONLY (never in assertions on
/// correctness paths).
#[derive(Debug)]
pub struct BenchTimer {
    start: Instant,
}

impl BenchTimer {
    pub fn start() -> Self {
        BenchTimer {
            start: Instant::now(),
        }
    }
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
    pub fn elapsed_ms(&self) -> u64 {
        self.elapsed().as_millis() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_known_epoch() {
        assert_eq!(format_iso8601_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_iso8601_utc(1_700_000_000_000),
            "2023-11-14T22:13:20.000Z"
        );
    }

    #[test]
    fn percentile_nearest_rank() {
        let v: Vec<f64> = (1..=100).map(|x| x as f64).collect();
        assert_eq!(percentile_sorted(&v, 50.0), 50.0);
        assert_eq!(percentile_sorted(&v, 99.0), 99.0);
        assert_eq!(percentile_sorted(&v, 100.0), 100.0);
        assert_eq!(percentile_sorted(&v, 0.0), 1.0);
        assert_eq!(percentile_sorted(&[], 50.0), 0.0);
    }

    #[test]
    fn latency_summary_shape() {
        let mut c = LatencyCollector::new();
        for _ in 0..100 {
            c.record(Duration::from_micros(500));
        }
        c.record(Duration::from_millis(60));
        let s = c.summary();
        assert_eq!(s.count, 101);
        assert!(s.p50_ms < 1.0);
        assert!(s.p99_ms <= 60.0);
        assert_eq!(s.max_ms, 60.0);
    }

    #[test]
    fn bound_check_logic() {
        assert!(BoundCheck::check("ok", 5.0, Some(1.0), Some(10.0)).passed);
        assert!(!BoundCheck::check("low", 0.5, Some(1.0), None).passed);
        assert!(!BoundCheck::check("high", 11.0, None, Some(10.0)).passed);
        assert!(BoundCheck::check("open", -1.0, None, None).passed);
    }

    #[test]
    fn growth_projection_math() {
        // 1000 B/record × 1M records/day = 1GB/day → 365GB raw →
        // 5439 segments of 64MiB.
        let p = project_ledger_growth(1000.0, 1_000_000.0, 365, Some(0.1));
        // 1000B × 1M rec/day × 365d = 3.65e11 B raw; /64MiB ⇒ 5439 segments.
        assert_eq!(p.raw_bytes_total, 3.65e11);
        assert_eq!(p.segment_count, 5439);
        assert_eq!(
            p.segment_count,
            (p.raw_bytes_total / PROJ_SEGMENT_MAX_BYTES as f64).ceil() as u64
        );
        assert!(p.exceeds_ledger_max_unarchived);
        assert!((p.est_archived_bytes - p.raw_bytes_total * 0.1).abs() < 1.0);
        // small rates stay bounded: 100B × 1k rec/day × 365d = 36.5MB
        let q = project_ledger_growth(100.0, 1_000.0, 365, None);
        assert!(!q.exceeds_ledger_max_unarchived);
        assert_eq!(q.segment_count, 1);
    }

    #[test]
    fn report_json_shape() {
        let mut r = BenchReport::new("selftest");
        r.metric("entries_per_sec", 12345.0, "entries/s");
        r.bound("min_eps", 12345.0, Some(10_000.0), None);
        r.note("hello");
        let v = r.to_json();
        assert!(v["meta"]["bench_name"] == "selftest");
        assert!(v["meta"]["timestamp_utc"].is_string());
        assert!(v["meta"]["git_sha"].is_string());
        assert_eq!(v["metrics"].as_array().unwrap().len(), 1);
        assert_eq!(v["bounds"].as_array().unwrap()[0]["passed"], true);
        assert!(r.bounds_pass());
    }

    #[test]
    fn report_write_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let r = BenchReport::new("roundtrip");
        let p = r.write(d.path()).unwrap();
        assert!(p.exists());
        let text = std::fs::read_to_string(&p).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["meta"]["bench_name"], "roundtrip");
    }

    #[test]
    fn synthetic_tree_small() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("tree");
        let st = build_synthetic_tree(&root, 500, 8).unwrap();
        assert!(st.entries_created >= 500);
        assert!(st.dirs_created > 0);
        // marker + stats written
        assert!(root.join(TREE_MARKER).exists());
        // reuse path
        let st2 = build_synthetic_tree(&root, 500, 8).unwrap();
        assert!(st2.reused);
    }
}
