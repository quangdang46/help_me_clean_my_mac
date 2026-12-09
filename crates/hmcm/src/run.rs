//! Daemon bootstrap entry — delegates to `crate::daemon::Daemon` (bead e4h).
//!
//! The full process model (scheduler tick loop, scan pipeline, lease
//! sweeper, exec worker, quarantine IPC, FSEvents, §40 shutdown order)
//! lives in `daemon.rs`. This file keeps only the `run_daemon` signature
//! `cli.rs` calls.

/// Foreground daemon run. `data_root` overrides `paths::data_root()`
/// (test/dev); `config` is the explicit `--config` path (None = default search).
pub async fn run_daemon(
    data_root: Option<std::path::PathBuf>,
    config: Option<std::path::PathBuf>,
) -> i32 {
    crate::daemon::Daemon::run(data_root, config).await
}
