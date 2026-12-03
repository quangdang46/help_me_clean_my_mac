# bench-results/

Machine-readable performance bench reports for HMCMM (bead `kj5.1`, spec
S32 "bench" row / S36 performance budget / S47 self-monitor thresholds /
S49 fixtures).

## HARD RULE

No bench or test ever touches real user files. All fixtures are synthetic:
trees under `<workspace>/target/bench-trees/` or `tempfile` tempdirs, replay
data generated in memory, store/journal writes in tempdirs only.

## Running the benches

All bench tests are `#[ignore]`d **and** gated on `HMCM_BENCH=1` — they
NEVER run in default `cargo test` / CI. Timings are machine-dependent;
run them on real hardware before releases.

```sh
# 1. Walker throughput on synthetic ~1M-entry tree (S36 ≥50k entries/s target)
HMCM_BENCH=1 cargo test -p hmcm-scan --test bench_walker --release -- --ignored --nocapture

# 2. RSS 24h soak via replay harness (S47 RSS thresholds)
HMCM_BENCH=1 cargo test -p hmcm-testkit --test bench_soak --release -- --ignored --nocapture

# 3+4. Ledger growth/rotation + F_FULLFSYNC journal cost
HMCM_BENCH=1 cargo test -p hmcm-store --test bench_store --release -- --ignored --nocapture
```

Use `--release` for meaningful numbers (debug builds are 5–20× slower and
will trip even the loose bounds).

### Knobs (env vars)

| var | default | meaning |
|---|---|---|
| `HMCM_BENCH_WALKER_FILES` | 1_000_000 | target entries in synthetic tree |
| `HMCM_BENCH_WALKER_FANOUT` | 32 | entries per directory |
| `HMCM_BENCH_WALKER_TREE` | `target/bench-trees/walker-1m` | tree location |
| `HMCM_BENCH_WALKER_WARMUP` | 1 | warmup scans before measuring |
| `HMCM_BENCH_MIN_EPS` | 10_000 | loose entries/sec floor (order-of-magnitude guard; spec target 50k is reported, not asserted) |
| `HMCM_BENCH_REBUILD` | unset | `=1` forces tree regeneration |
| `HMCM_BENCH_SOAK_CYCLES` | 1440 | replay cycles (60s cadence ⇒ 24h) |
| `HMCM_BENCH_SOAK_CASES` | 1000 | replay cases per cycle |
| `HMCM_BENCH_RSS_MAX_BYTES` | 512 MiB | peak-RSS bound (S47 throttle=1 GiB, warn=768 MiB) |
| `HMCM_BENCH_FSYNC_RECORDS` | 400 | journal appends per phase |
| `HMCM_BENCH_NOTE_BATCH` | 32 | NOTE records per simulated batch flush |
| `HMCM_BENCH_FSYNC_P99_MS` | 50 | S47 p99 alert threshold bound |
| `HMCM_BENCH_OUT` | `bench-results/` | report output dir |
| `HMCM_BENCH_GIT_SHA` | `git rev-parse HEAD` | sha override (CI without .git) |

### Expected runtime (reference Apple-silicon Mac)

| bench | first run | warm re-run |
|---|---|---|
| walker | tree gen ~1–4 min + 2 scans ~1–2 min | ~1–2 min (tree reused) |
| soak | ~1–3 min (1.44M case replays) | same |
| store | ~1–2 min (fsync-bound, ~1200 appends) | same |

Quick smoke: `HMCM_BENCH_WALKER_FILES=50000`, `HMCM_BENCH_SOAK_CYCLES=10`,
`HMCM_BENCH_FSYNC_RECORDS=50`.

## Report format

Each run writes `<bench-name>-<unix_ms>.json`:

```json
{
  "meta": {
    "timestamp_utc": "2026-12-03T12:34:56.789Z",
    "unix_ms": 1733232896789,
    "git_sha": "abc123…",
    "machine_model": "Mac14,7",
    "os_version": "15.x",
    "bench_name": "walker-throughput",
    "env_notes": ["target_entries=1000000", "…"]
  },
  "metrics": [
    {"name": "entries_per_sec", "value": 81234.5, "unit": "entries/s"},
    {"name": "s47_thresholds", "detail": {"rss_warn_bytes": 805306368}}
  ],
  "bounds": [
    {"name": "entries_per_sec_floor", "actual": 81234.5,
     "min": 10000.0, "max": null, "passed": true}
  ],
  "notes": ["tree reused from previous run (marker match)"]
}
```

- `metrics[]` — `value`+`unit` for scalars, `detail` for structured blobs
  (latency summaries, projections, threshold tables).
- `bounds[]` — the loose regression-catching assertions; `passed=false`
  fails the test. Bounds are order-of-magnitude guards ONLY (S32) — never
  tight timing thresholds.

## Release process

Per release: run all four benches on the reference machine, then commit a
markdown summary table (date, git sha, machine, macOS, key metrics, bound
results) alongside the JSON reports in this directory for trend tracking.
JSON reports are small (~KB) and safe to commit.

## Self-tests

`hmcm-testkit`'s `tests/benchutil_selftest.rs` (embedded unit tests in
`src/benchutil.rs`) run under NORMAL `cargo test` — they cover report JSON
shape, percentile math, growth-projection math, bound-check logic and
tiny tempdir tree generation. No timing assertions, no bench env needed.
