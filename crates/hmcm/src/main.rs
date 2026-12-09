// Spec-note formatting, wide typed callbacks, and hand-written retry loops are
// intentional; keep clippy focused on correctness and safety invariants.
#![allow(clippy::doc_lazy_continuation, clippy::doc_overindented_list_items)]
#![allow(clippy::cloned_ref_to_slice_refs, clippy::manual_clamp)]
#![allow(
    clippy::manual_try_fold,
    clippy::too_many_arguments,
    clippy::type_complexity
)]
#![cfg_attr(test, allow(clippy::field_reassign_with_default))]

//! hmcm — one binary: daemon, CLI, IPC server/client, hooks, doctor.
//!
//! Module map (beads):
//! - paths.rs          : data-root/socket/plist/log path helpers
//! - instance.rs       : single-instance flock + CLOEXEC (l6d, §13.3)
//! - ipc.rs            : length-prefixed JSON frames + getpeereid auth
//!                       + backpressure + client (ngc, §25.2/§39)
//! - cli.rs            : full clap surface (jv7, §25.3)
//! - doctor.rs         : capability report (pol, §25.4/§41)
//! - monitor.rs        : self-monitor thresholds (6f8, §47)
//! - launchd_svc.rs    : plist gen + install/uninstall/status (7ob, §40)
//! - notify_dispatch.rs: S45 catalog + throttle + ledger records (baz.1)
//! - run.rs            : `run_daemon` delegate → daemon::Daemon (e4h)
//! - daemon.rs         : process model — scheduler tick loop, scan
//!                       pipeline, lease sweeper, exec worker, IPC
//!                       dispatcher, FSEvents, §40 shutdown (e4h)
//! - scheduler.rs      : lib-side tick planner (TickInput → TickPlan,
//!                       mode gate, pause, cycle tracker) (e4h)
//!
//! p3F owns agent*/lease/hook internals — not touched here.

// This is a BINARY crate: `pub` items in modules are still flagged
// dead_code when only tests or not-yet-landed sibling beads consume
// them. The IPC/doctor/monitor/launchd surface is intentionally broader
// than what the minimal daemon bootstrap calls today.
#![allow(dead_code)]

mod cli;
mod daemon;
mod doctor;
mod explain;
mod hook_shim;
mod instance;
use hmcm::{ipc, paths};
mod launchd_svc;
mod monitor;
mod notify_dispatch;
mod run;

use clap::Parser;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hmcm=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = cli::Cli::parse();
    let code = cli::run(&cli).await;
    std::process::exit(code);
}
