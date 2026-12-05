//! Manual live-ledger verification (2w9): point HMCM_LIVE_LEDGER_DIR at
//! a real ledger dir and run with --ignored. Read-only — never writes.
//! Measures read_range cost on compressed history (Gate-1 soak_report
//! path) so we know the report's real runtime on multi-GB ledgers.

use hmcm_store::ledger::{kinds, Ledger};
use std::time::Instant;

#[test]
#[ignore = "manual: set HMCM_LIVE_LEDGER_DIR to a real ledger dir"]
fn live_ledger_read_range_over_gz_history() {
    let dir = std::env::var("HMCM_LIVE_LEDGER_DIR").expect("HMCM_LIVE_LEDGER_DIR");
    let dir = std::path::Path::new(&dir);
    assert!(dir.is_dir(), "{dir:?} not a dir");

    let t = Instant::now();
    let ledger = Ledger::open(dir).unwrap();
    eprintln!("open: {:?}", t.elapsed());

    let t = Instant::now();
    let recs = ledger
        .read_range(
            i64::MIN,
            i64::MAX,
            &[kinds::SCAN_CYCLE, kinds::DAEMON_STARTED],
        )
        .unwrap();
    eprintln!(
        "read_range(scan_cycle+daemon_started): {} recs in {:?}",
        recs.len(),
        t.elapsed()
    );
    for r in recs.iter().take(3) {
        eprintln!("  seq={} kind={} ts={}", r.seq, r.kind, r.ts_ms);
    }
    if let Some(last) = recs.last() {
        eprintln!("  last seq={} kind={}", last.seq, last.kind);
    }

    let t = Instant::now();
    let st = ledger.stats().unwrap();
    eprintln!("stats: {st:?} in {:?}", t.elapsed());
}
