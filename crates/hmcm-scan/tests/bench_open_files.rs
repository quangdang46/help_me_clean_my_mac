//! Bench: `OpenFilesIndex` vs linear `open_files_intersect` scaling
//! (bead lzw — the ~54%-CPU hot path on a 111k-candidate Caches scan).
//!
//! GATED: `#[ignore]` + `HMCM_BENCH=1`. NEVER runs in default CI —
//! timings are machine-dependent. Run:
//!
//! ```sh
//! HMCM_BENCH=1 cargo test -p hmcm-scan --test bench_open_files -- --ignored --nocapture
//! ```
//!
//! Method: synthetic open-file refs + candidate paths shaped like a
//! `~/Library/Caches` scan (deep shared prefixes — the case that makes
//! path compares expensive). The INDEX path is timed over ALL candidates;
//! the LINEAR path is timed over a sample
//! (`HMCM_BENCH_OPEN_LINEAR_SAMPLE`, default 5000) and extrapolated —
//! quadratic-at-scale is exactly what we're measuring, so the linear leg
//! is sampled to keep the bench bounded. Equivalence is asserted on the
//! sampled candidates (full randomized equivalence lives in
//! `veto::tests::open_files_index_matches_linear_scan`).
//!
//! dev+ino note: `ProcPathRef` carries dev/ino, but veto semantics are
//! ANCESTOR-prefix matching (an open fd inside the candidate tree vetoes
//! the whole tree) — dev+ino equality cannot express "descendant of".
//! The ancestor-set index preserves the exact semantics; see veto.rs.

use std::path::PathBuf;

use hmcm_core::traits::{ProcPathRef, ProcRelation};
use hmcm_scan::veto::{open_files_intersect, OpenFilesIndex};
use hmcm_testkit::benchutil::{bench_enabled, env_u64, BenchReport, BenchTimer};

const BASE: &str = "/Users/bench/Library/Caches";

/// Deterministic xorshift64* — same shape as veto::tests.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Small component alphabet ⇒ heavy shared prefixes (realistic for
/// app-bundle cache dirs and the adversarial case for string-prefix
/// shortcuts).
const PARTS: [&str; 24] = [
    "com.apple.Safari",
    "com.apple.dt.Xcode",
    "com.google.Chrome",
    "com.spotify.client",
    "com.tinyspeck.slackmacgap",
    "Homebrew",
    "pip",
    "npm",
    "yarn",
    "cargo",
    "go-build",
    "ms-playwright",
    "puppeteer",
    "JetBrains",
    "Code",
    "Docker",
    "colima",
    "typesense",
    "node-gyp",
    "Cypress",
    "target",
    "DerivedData",
    "SourcePackages",
    "tmp",
];

fn rand_path(rng: &mut Rng, depth: u64) -> PathBuf {
    let mut p = PathBuf::from(BASE);
    for _ in 0..depth {
        let comp = rng.below(PARTS.len() as u64) as usize;
        p.push(PARTS[comp]);
        // numeric leaf fan-out under each component
        if rng.below(3) == 0 {
            let leaf = rng.below(0xfff);
            p.push(format!("{leaf:x}"));
        }
    }
    p
}

fn gen_refs(n: u64, rng: &mut Rng) -> Vec<ProcPathRef> {
    (0..n)
        .map(|i| {
            let d1 = 3 + rng.below(4);
            let path = rand_path(rng, d1);
            let canonical = if rng.below(3) == 0 {
                let d2 = 3 + rng.below(4);
                Some(rand_path(rng, d2))
            } else {
                None
            };
            ProcPathRef {
                pid: (i % 4096) as u32,
                path,
                canonical,
                dev: 1,
                ino: i,
                relation: ProcRelation::Fd,
            }
        })
        .collect()
}

fn gen_cands(m: u64, refs: &[ProcPathRef], rng: &mut Rng) -> Vec<PathBuf> {
    (0..m)
        .map(|_| {
            // ~4% of candidates are ancestors-or-self of a real open ref
            // → guaranteed hits, exercising the positive path too.
            if !refs.is_empty() && rng.below(25) == 0 {
                let pick = rng.below(refs.len() as u64) as usize;
                let r = &refs[pick];
                let src = r.canonical.as_ref().unwrap_or(&r.path);
                let skip = rng.below(3) as usize; // self / parent / grandparent
                src.ancestors().nth(skip).unwrap_or(src).to_path_buf()
            } else {
                let d = 2 + rng.below(5);
                rand_path(rng, d)
            }
        })
        .collect()
}

#[test]
#[ignore = "bench: machine-dependent, run with HMCM_BENCH=1"]
fn open_files_index_vs_linear_scaling() {
    if !bench_enabled() {
        eprintln!("bench_open_files: set HMCM_BENCH=1 to run (skipping)");
        return;
    }

    let n_refs = env_u64("HMCM_BENCH_OPEN_REFS", 5_000);
    let n_cands = env_u64("HMCM_BENCH_OPEN_CANDS", 100_000);
    let linear_sample = env_u64("HMCM_BENCH_OPEN_LINEAR_SAMPLE", 5_000) as usize;
    let min_speedup = env_u64("HMCM_BENCH_OPEN_MIN_SPEEDUP", 5);

    let mut report = BenchReport::new("open-files-index-vs-linear");
    report.meta.env_notes = vec![
        format!("open_refs={n_refs}"),
        format!("candidates={n_cands}"),
        format!("linear_sample={linear_sample}"),
        format!("min_speedup={min_speedup}"),
    ];

    let mut rng = Rng(0x9e3779b97f4a7c15);
    let refs = gen_refs(n_refs, &mut rng);
    let cands = gen_cands(n_cands, &refs, &mut rng);
    report.metric("open_refs", refs.len() as f64, "refs");
    report.metric("candidates", cands.len() as f64, "candidates");

    // ---- INDEX path (the production path via DecisionCtx) ---------------
    let t_build = BenchTimer::start();
    let idx = OpenFilesIndex::from_refs(&refs);
    let build_s = t_build.elapsed().as_secs_f64();
    report.metric("index_ancestors", idx.len() as f64, "paths");
    report.metric("index_build_s", build_s, "s");

    let t_idx = BenchTimer::start();
    let mut idx_hits = 0u64;
    let mut idx_sample_hits: Vec<bool> = Vec::with_capacity(linear_sample);
    for (i, c) in cands.iter().enumerate() {
        let hit = idx.intersects(c);
        idx_hits += hit as u64;
        if i < linear_sample {
            idx_sample_hits.push(hit);
        }
    }
    let idx_s = t_idx.elapsed().as_secs_f64();
    report.metric("index_query_s", idx_s, "s");
    report.metric("index_hits", idx_hits as f64, "candidates");

    // ---- LINEAR path (pre-fix open_files_intersect) — sampled ------------
    let sample = linear_sample.min(cands.len());
    let t_lin = BenchTimer::start();
    let mut lin_hits = 0u64;
    for (i, c) in cands.iter().take(sample).enumerate() {
        let hit = open_files_intersect(c, &refs);
        lin_hits += hit as u64;
        // equivalence spot-check on the same candidates the linear leg ran
        assert_eq!(
            hit,
            idx_sample_hits[i],
            "index/linear divergence on candidate {}",
            c.display()
        );
    }
    let lin_sample_s = t_lin.elapsed().as_secs_f64();
    let lin_extrap_s = if sample > 0 {
        lin_sample_s * (cands.len() as f64 / sample as f64)
    } else {
        0.0
    };
    report.metric("linear_sample_s", lin_sample_s, "s");
    report.metric("linear_extrapolated_s", lin_extrap_s, "s");
    report.metric("linear_sample_hits", lin_hits as f64, "candidates");

    let speedup = if lin_extrap_s > 0.0 {
        lin_extrap_s / (idx_s + build_s).max(1e-9)
    } else {
        0.0
    };
    report.metric("speedup_vs_linear", speedup, "x");
    report.note(
        "linear leg is sampled + extrapolated (O(candidates×refs)); index leg \
         is O(Σ path depth) build + O(1) per candidate. dev+ino was evaluated \
         and rejected: veto semantics are ancestor-prefix, not file equality.",
    );

    let path = report.write_default().expect("bench report write");
    eprintln!("bench_open_files report: {}", path.display());
    eprintln!(
        "open-files: {} refs × {} cands — index {:.3}s (build {:.3}s) vs \
         linear ~{:.1}s extrapolated ⇒ ~{:.0}x faster",
        refs.len(),
        cands.len(),
        idx_s,
        build_s,
        lin_extrap_s,
        speedup,
    );

    assert!(
        idx_s + build_s < lin_extrap_s,
        "index path not faster than linear"
    );
    assert!(
        speedup >= min_speedup as f64,
        "speedup {speedup:.1}x below floor {min_speedup}x"
    );
    assert!(report.bounds_pass(), "bound check failed — see report");
}
