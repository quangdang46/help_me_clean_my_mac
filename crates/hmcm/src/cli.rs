//! CLI surface (bead jv7, spec §25.3/S13.6).
//!
//! One binary `hmcm`, all subcommands. Global flags: `--config`,
//! `--data-root`, `--json`, `--quiet`, `--no-color`.
//!
//! Exit codes (stable contract — do not renumber):
//! `0` ok / `1` generic / `2` usage (clap) / `3` daemon-unreachable /
//! `4` policy-invalid / `5` permission.
//!
//! EVERY subcommand that talks to a running daemon goes through the IPC
//! client (E9.2) — the CLI never performs filesystem mutation directly,
//! even for things that look simple like `hmcm quarantine purge <id>`
//! (routes through IPC to the single exec-worker, preserving SI-9
//! serialization).
//!
//! `--no-daemon` scan is OBSERVE-ONLY ALWAYS — enforced at the type
//! level: [`ObserveOnlyReport`] has no plan/exec surface; the only way
//! to produce it is [`observe_scan`], which performs read-only
//! enumeration and returns a report struct. There is no code path from
//! an `ObserveOnlyReport` to a mutation.

use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::path::PathBuf;

use crate::ipc::{IpcClient, IpcError};

// ---------------------------------------------------------------------------
// Clap model — full §25.3 surface
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(name = "hmcm", version, about = "HMCM — keep your Mac clean, safely")]
pub struct Cli {
    /// Path to guardian.yaml config.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// Override data root (default: ~/Library/Application Support/hmcm
    /// or $HMCM_DATA_ROOT).
    #[arg(long, global = true)]
    pub data_root: Option<PathBuf>,
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,
    /// Suppress non-essential output.
    #[arg(long, global = true)]
    pub quiet: bool,
    /// Disable colored output.
    #[arg(long, global = true)]
    pub no_color: bool,

    #[command(subcommand)]
    pub cmd: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Daemon lifecycle. Bare `hmcm daemon` RUNS the daemon in the
    /// foreground — this is what the launchd plist invokes
    /// (ProgramArguments=[hmcm, daemon], §40).
    Daemon {
        #[command(subcommand)]
        cmd: Option<DaemonCmd>,
    },
    /// launchd service management.
    Service {
        #[command(subcommand)]
        cmd: ServiceCmd,
    },
    /// Scan for cleanable candidates. `--no-daemon` is OBSERVE-ONLY.
    Scan {
        /// Deep scan (vs incremental).
        #[arg(long)]
        full: bool,
        /// Restrict to these roots (repeatable).
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Observe-only local scan — NEVER mutates, no daemon required.
        #[arg(long)]
        no_daemon: bool,
    },
    /// Daemon status.
    Status {
        /// Watch mode: re-poll every 2s until Ctrl-C.
        #[arg(long)]
        watch: bool,
    },
    /// Build a cleanup plan.
    Plan {
        /// Auto-approve SAFE-tier ops in the plan.
        #[arg(long)]
        approve_safe: bool,
    },
    /// Approve a plan (optionally a subset of ops).
    Approve {
        plan_id: String,
        /// Approve only these op ids (repeatable).
        #[arg(long = "only")]
        only: Vec<String>,
        /// Validate without executing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Reject a plan.
    Reject { plan_id: String },
    /// Run verification for an op (or pending verifications).
    Verify { op_id: Option<String> },
    /// Quarantine management.
    Quarantine {
        #[command(subcommand)]
        cmd: QuarantineCmd,
    },
    /// Agent-session leases.
    Lease {
        #[command(subcommand)]
        cmd: LeaseCmd,
    },
    /// Agent session inspection.
    Agent {
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// Reviewer requests.
    Review {
        #[command(subcommand)]
        cmd: ReviewCmd,
    },
    /// Recent notifications / advice.
    Advise {
        /// Filter by category.
        #[arg(long)]
        category: Option<String>,
    },
    /// Capability report.
    Doctor {
        /// Deep probes (per-root TCC may prompt; fd/fsync/reviewer checks).
        #[arg(long)]
        deep: bool,
        /// Attempt automated remediation where possible.
        #[arg(long)]
        fix: bool,
    },
    /// Config file inspection.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Policy inspection / mode transitions.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Read-only decision explainer: why was this path flagged,
    /// skipped, or protected? Local index+ledger read — no daemon
    /// round-trip, works while the daemon is mid-cycle.
    Explain {
        /// Path (or `cand-…` id) to explain.
        path: PathBuf,
        /// Also scan compressed archive segments (slower; default is
        /// the active ledger dir only).
        #[arg(long)]
        deep: bool,
    },
    /// Ledger inspection.
    Ledger {
        #[command(subcommand)]
        cmd: LedgerCmd,
    },
    /// Agent hook shim: stdin JSON → lease IPC, ALWAYS exit 0.
    /// `hmcm hook <agent> [event]` — event normally comes from the stdin
    /// payload (`hook_event_name`); the positional arg is a fallback.
    Hook {
        /// Agent adapter: claude | codex | devin (generic map applies).
        agent: String,
        /// Optional event override (e.g. `hmcm hook claude SessionStart`).
        event: Option<String>,
    },
    /// Print shell completion script.
    Completion { shell: String },
}

#[derive(Subcommand, Debug)]
pub enum DaemonCmd {
    /// Install the launchd job.
    Install,
    /// Uninstall the launchd job.
    Uninstall,
    /// launchd + IPC status.
    Status,
    /// Show log file locations and recent stderr tail.
    Logs,
    /// Run the daemon in the foreground (what launchd invokes).
    Run,
}

#[derive(Subcommand, Debug)]
pub enum ServiceCmd {
    Status,
    Install,
    Uninstall,
}

#[derive(Subcommand, Debug)]
pub enum QuarantineCmd {
    List,
    Restore { id: String },
    Purge { id: String },
    Stats,
}

#[derive(Subcommand, Debug)]
pub enum LeaseCmd {
    /// Acquire a session lease for the current directory.
    Acquire {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value = "cli")]
        owner: String,
        #[arg(long)]
        session_id: Option<String>,
        /// Lease TTL in seconds (60..=leases.max_ttl_secs, default 86400).
        /// Omit for the daemon's leases.default_ttl_secs (900). Out of
        /// range is rejected by the daemon (E_ARG), never clamped.
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    Release {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        session_id: Option<String>,
    },
    Heartbeat {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        session_id: Option<String>,
        /// Extension TTL in seconds (60..=leases.max_ttl_secs).
        /// Omit for the daemon's leases.default_ttl_secs (900).
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    List,
}

#[derive(Subcommand, Debug)]
pub enum AgentCmd {
    Sessions {
        #[arg(long)]
        agent: Option<String>,
    },
    /// Install lifecycle hooks into the agent's settings file
    /// (idempotent JSON merge; spec §26.3). Local agent-config mutation —
    /// deliberately NOT routed through the daemon (it owns HMCM state,
    /// not third-party settings files).
    InstallHooks {
        /// Agent: claude | codex | devin. Omit for all hook-enabled agents.
        agent: Option<String>,
        /// Diff-only: report what would change; write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Verify installed hooks match expectation; report drift.
        #[arg(long)]
        doctor: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ReviewCmd {
    /// Request review for candidate ops.
    Request {
        #[arg(required = true)]
        candidate_ids: Vec<String>,
    },
    /// Check review status.
    Status { request_id: Option<String> },
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    Show,
    Validate,
    Path,
}

#[derive(Subcommand, Debug)]
pub enum PolicyCmd {
    Get,
    Mode { mode: String },
}

#[derive(Subcommand, Debug)]
pub enum LedgerCmd {
    Tail {
        n: Option<u64>,
    },
    Stats,
    /// Phase-1 soak gate (S52.3/E13): candidates+verdicts+coverage over
    /// ≥N days with zero mutating clean_ops.
    Soak {
        /// Required soak span in days (default 7).
        days: Option<u64>,
    },
    /// Phase-2 exit gate (S52.3/E13): ≥50 verified ops, restore
    /// roundtrip, reclaim confirmed, regret=0, no unexplained outcomes.
    Phase2,
    Replay {
        from: Option<String>,
        to: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Exit codes
// ---------------------------------------------------------------------------

pub const EXIT_OK: i32 = 0;
pub const EXIT_GENERIC: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_UNREACHABLE: i32 = 3;
pub const EXIT_POLICY: i32 = 4;
pub const EXIT_PERMISSION: i32 = 5;

/// Map an IPC failure to the stable exit-code contract.
fn exit_code_for(e: &IpcError) -> i32 {
    if e.is_unreachable() {
        return EXIT_UNREACHABLE;
    }
    match e.code() {
        Some("E_AUTH") | Some("HMCMM-5005") => EXIT_PERMISSION,
        Some("HMCMM-4003") => EXIT_POLICY, // PolicyInvalid
        _ => EXIT_GENERIC,
    }
}

// ---------------------------------------------------------------------------
// IPC helper
// ---------------------------------------------------------------------------

fn socket_for(data_root: Option<&PathBuf>) -> PathBuf {
    match data_root {
        Some(r) => r.join("hmcm.sock"),
        None => crate::paths::socket_path(),
    }
}

async fn ipc_call(cli: &Cli, cmd: &str, args: Value) -> Result<Value, IpcError> {
    let client = IpcClient::new(socket_for(cli.data_root.as_ref()));
    client.call(cmd, args).await
}

fn print_value(cli: &Cli, v: &Value) {
    if cli.json || cli.quiet {
        println!(
            "{}",
            serde_json::to_string(v).unwrap_or_else(|_| "null".into())
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(v).unwrap_or_else(|_| "null".into())
        );
    }
}

fn err_exit(cli: &Cli, e: &IpcError) -> i32 {
    if !cli.quiet {
        eprintln!("hmcm: {}", e.message());
    }
    exit_code_for(e)
}

// ---------------------------------------------------------------------------
// --no-daemon scan — OBSERVE-ONLY, type-enforced
// ---------------------------------------------------------------------------

/// Report produced ONLY by observe-mode scanning. Deliberately has NO
/// plan/approve/exec methods — the type system makes it impossible to
/// "upgrade" an observe scan into a mutation. This is the type-level
/// enforcement jv7 requires for `--no-daemon`.
pub struct ObserveOnlyReport {
    pub roots: Vec<PathBuf>,
    pub entries_seen: u64,
    pub bytes_seen: u64,
    pub dirs: u64,
    pub files: u64,
    pub symlinks_skipped: u64,
    /// Hard-veto / unreadable skips.
    pub skipped: u64,
    /// Always true — marker field for JSON consumers.
    pub observe_only: bool,
    pub truncated: bool,
}

impl ObserveOnlyReport {
    pub fn to_json(&self) -> Value {
        json!({
            "observe_only": self.observe_only,
            "roots": self.roots,
            "entries_seen": self.entries_seen,
            "bytes_seen": self.bytes_seen,
            "dirs": self.dirs,
            "files": self.files,
            "symlinks_skipped": self.symlinks_skipped,
            "skipped": self.skipped,
            "truncated": self.truncated,
        })
    }
}

/// Caps so an observe scan can never run away (defensive bound; a real
/// scan goes through the daemon's budgeted scheduler).
const OBSERVE_MAX_ENTRIES: u64 = 500_000;
const OBSERVE_MAX_DEPTH: u32 = 64;

/// Read-only recursive enumeration. Skips symlinks entirely (never
/// follows), counts bytes via metadata only. NO writes, NO locks, NO
/// journal/ledger — pure observation.
pub fn observe_scan(roots: &[PathBuf]) -> ObserveOnlyReport {
    let mut rep = ObserveOnlyReport {
        roots: roots.to_vec(),
        entries_seen: 0,
        bytes_seen: 0,
        dirs: 0,
        files: 0,
        symlinks_skipped: 0,
        skipped: 0,
        observe_only: true,
        truncated: false,
    };
    for root in roots {
        walk_observe(root, 0, &mut rep);
        if rep.entries_seen >= OBSERVE_MAX_ENTRIES {
            rep.truncated = true;
            break;
        }
    }
    rep
}

fn walk_observe(path: &PathBuf, depth: u32, rep: &mut ObserveOnlyReport) {
    if depth > OBSERVE_MAX_DEPTH || rep.entries_seen >= OBSERVE_MAX_ENTRIES {
        rep.truncated = true;
        return;
    }
    let md = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => {
            rep.skipped += 1;
            return;
        }
    };
    let ft = md.file_type();
    if ft.is_symlink() {
        rep.symlinks_skipped += 1;
        return; // NEVER follow — observe-only and race-safe
    }
    rep.entries_seen += 1;
    if ft.is_dir() {
        rep.dirs += 1;
        if let Ok(rd) = std::fs::read_dir(path) {
            for e in rd.flatten() {
                walk_observe(&e.path(), depth + 1, rep);
                if rep.entries_seen >= OBSERVE_MAX_ENTRIES {
                    rep.truncated = true;
                    return;
                }
            }
        } else {
            rep.skipped += 1;
        }
    } else {
        rep.files += 1;
        rep.bytes_seen += md.len();
    }
}

// ---------------------------------------------------------------------------
// hook shim — implemented in hook_shim.rs (bead 7uf, spec §26.2/§26.3)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// dispatch
// ---------------------------------------------------------------------------

pub async fn run(cli: &Cli) -> i32 {
    match &cli.cmd {
        Commands::Daemon { cmd } => match cmd {
            // launchd invokes `hmcm daemon` with no args → run foreground.
            None => crate::run::run_daemon(cli.data_root.clone(), cli.config.clone()).await,
            Some(c) => run_daemon_cmd(cli, c).await,
        },
        Commands::Service { cmd } => run_service_cmd(cli, cmd).await,
        Commands::Scan {
            full,
            roots,
            no_daemon,
        } => run_scan(cli, *full, roots, *no_daemon).await,
        Commands::Status { watch } => run_status(cli, *watch).await,
        Commands::Plan { approve_safe } => {
            match ipc_call(cli, "plan", json!({"approve_safe": approve_safe})).await {
                Ok(v) => {
                    print_value(cli, &v);
                    EXIT_OK
                }
                Err(e) => err_exit(cli, &e),
            }
        }
        Commands::Approve {
            plan_id,
            only,
            dry_run,
        } => {
            let args = json!({
                "plan_id": plan_id,
                "only": only,
                "dry_run": dry_run,
            });
            match ipc_call(cli, "approve", args).await {
                Ok(v) => {
                    print_value(cli, &v);
                    EXIT_OK
                }
                Err(e) => err_exit(cli, &e),
            }
        }
        Commands::Reject { plan_id } => {
            match ipc_call(cli, "reject", json!({"plan_id": plan_id})).await {
                Ok(v) => {
                    print_value(cli, &v);
                    EXIT_OK
                }
                Err(e) => err_exit(cli, &e),
            }
        }
        Commands::Verify { op_id } => {
            let args = op_id
                .as_ref()
                .map(|o| json!({"op_id": o}))
                .unwrap_or(json!({}));
            match ipc_call(cli, "verify", args).await {
                Ok(v) => {
                    print_value(cli, &v);
                    EXIT_OK
                }
                Err(e) => err_exit(cli, &e),
            }
        }
        Commands::Quarantine { cmd } => run_quarantine(cli, cmd).await,
        Commands::Lease { cmd } => run_lease(cli, cmd).await,
        Commands::Agent { cmd } => match cmd {
            AgentCmd::Sessions { agent } => {
                let args = agent
                    .as_ref()
                    .map(|a| json!({"agent": a}))
                    .unwrap_or(json!({}));
                match ipc_call(cli, "agent_sessions", args).await {
                    Ok(v) => {
                        print_value(cli, &v);
                        EXIT_OK
                    }
                    Err(e) => err_exit(cli, &e),
                }
            }
            AgentCmd::InstallHooks {
                agent,
                dry_run,
                doctor,
            } => run_install_hooks(cli, agent.as_deref(), *dry_run, *doctor),
        },
        Commands::Review { cmd } => match cmd {
            ReviewCmd::Request { candidate_ids } => {
                match ipc_call(
                    cli,
                    "review_request",
                    json!({"candidate_ids": candidate_ids}),
                )
                .await
                {
                    Ok(v) => {
                        print_value(cli, &v);
                        EXIT_OK
                    }
                    Err(e) => err_exit(cli, &e),
                }
            }
            ReviewCmd::Status { request_id } => {
                let args = request_id
                    .as_ref()
                    .map(|r| json!({"request_id": r}))
                    .unwrap_or(json!({}));
                match ipc_call(cli, "review_status", args).await {
                    Ok(v) => {
                        print_value(cli, &v);
                        EXIT_OK
                    }
                    Err(e) => err_exit(cli, &e),
                }
            }
        },
        Commands::Advise { category } => run_advise(cli, category.as_deref()).await,
        Commands::Doctor { deep, fix } => {
            // Fail closed: --fix previously advertised remediation but
            // silently ran the read-only report. Until a remediation
            // actually executes, say so and exit non-zero.
            if *fix {
                eprintln!("hmcm doctor --fix: remediation not implemented (report-only build)");
                return EXIT_GENERIC;
            }
            let report = if *deep {
                let mut r = crate::doctor::collect(false);
                r.checks.extend(crate::doctor::collect_deep_extras());
                // One runner call covers both read-only tmutil verbs.
                r.checks.push(crate::doctor::snapshot_probe(true));
                r
            } else {
                crate::doctor::collect(false)
            };
            print_value(cli, &serde_json::to_value(&report).unwrap_or(json!({})));
            match report.verdict.as_str() {
                "blocked" => EXIT_GENERIC,
                "degraded" => EXIT_GENERIC,
                _ => EXIT_OK,
            }
        }
        Commands::Config { cmd } => run_config(cli, cmd),
        Commands::Policy { cmd } => run_policy(cli, cmd).await,
        Commands::Explain { path, deep } => {
            let data_root = cli
                .data_root
                .clone()
                .unwrap_or_else(crate::paths::data_root);
            match crate::explain::explain(&data_root, path, *deep) {
                Ok(v) => {
                    if cli.json || cli.quiet {
                        println!("{}", serde_json::to_string(&v).unwrap_or_default());
                    } else {
                        // Human summary first, full JSON after a marker
                        // so scripts can still parse --json output.
                        if let Some(lines) = v.get("explanation").and_then(Value::as_array) {
                            for l in lines.iter().filter_map(Value::as_str) {
                                println!("{l}");
                            }
                            println!("---");
                        }
                        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                    }
                    EXIT_OK
                }
                Err(e) => {
                    if !cli.quiet {
                        eprintln!("hmcm: explain: {e}");
                    }
                    EXIT_GENERIC
                }
            }
        }
        Commands::Ledger { cmd } => run_ledger(cli, cmd).await,
        Commands::Hook { agent, event } => {
            crate::hook_shim::run(
                Some(agent),
                event.as_deref(),
                &socket_for(cli.data_root.as_ref()),
            )
            .await
        }
        Commands::Completion { shell } => {
            print!("{}", completion_script(shell));
            EXIT_OK
        }
    }
}

/// `hmcm agent install-hooks` — local settings-file merge (spec §26.3).
/// Synchronous, no daemon round-trip; reports JSON via the standard
/// `--json`/pretty printer. `--doctor` exits non-zero on drift.
fn run_install_hooks(cli: &Cli, agent: Option<&str>, dry_run: bool, doctor: bool) -> i32 {
    use hmcm::agent::installer::{self, InstallOptions};
    if doctor {
        // Read-only drift check; non-zero exit if ANY agent reports drift.
        let agents: Vec<String> = match agent {
            Some(a) => vec![a.to_string()],
            None => vec!["claude".into(), "codex".into(), "devin".into()],
        };
        let mut reports = Vec::new();
        let mut all_ok = true;
        for a in &agents {
            match installer::doctor(a, None) {
                Ok(r) => {
                    all_ok &= r.ok;
                    reports.push(r.to_json());
                }
                Err(e) => {
                    if !cli.quiet {
                        eprintln!("hmcm: {e}");
                    }
                    return EXIT_GENERIC;
                }
            }
        }
        print_value(cli, &Value::Array(reports));
        return if all_ok { EXIT_OK } else { EXIT_GENERIC };
    }
    let opts = InstallOptions {
        dry_run,
        home: None,
    };
    let res = match agent {
        Some(a) => installer::install(a, &opts).map(|r| vec![r]),
        None => installer::install_all(&opts),
    };
    match res {
        Ok(reports) => {
            let v = Value::Array(reports.iter().map(|r| r.to_json()).collect());
            print_value(cli, &v);
            EXIT_OK
        }
        Err(e) => {
            if !cli.quiet {
                eprintln!("hmcm: {e}");
            }
            EXIT_GENERIC
        }
    }
}

async fn run_daemon_cmd(cli: &Cli, cmd: &DaemonCmd) -> i32 {
    match cmd {
        DaemonCmd::Install => service_install(cli).await,
        DaemonCmd::Uninstall => service_uninstall(cli).await,
        DaemonCmd::Status => service_status(cli).await,
        DaemonCmd::Logs => {
            let out = crate::paths::stdout_log();
            let err = crate::paths::stderr_log();
            println!("stdout: {}", out.display());
            println!("stderr: {}", err.display());
            if let Ok(text) = std::fs::read_to_string(&err) {
                let tail: Vec<&str> = text.lines().rev().take(50).collect();
                println!("--- stderr tail ---");
                for l in tail.iter().rev() {
                    println!("{l}");
                }
            }
            EXIT_OK
        }
        DaemonCmd::Run => crate::run::run_daemon(cli.data_root.clone(), cli.config.clone()).await,
    }
}

async fn run_service_cmd(cli: &Cli, cmd: &ServiceCmd) -> i32 {
    match cmd {
        ServiceCmd::Status => service_status(cli).await,
        ServiceCmd::Install => service_install(cli).await,
        ServiceCmd::Uninstall => service_uninstall(cli).await,
    }
}

async fn service_install(cli: &Cli) -> i32 {
    let ctx = crate::launchd_svc::PlistContext::from_env();
    match crate::launchd_svc::install(&ctx) {
        Ok(out) => {
            if !cli.quiet {
                println!(
                    "installed {} (launchctl bootstrap ok)",
                    crate::launchd_svc::LABEL
                );
                let _ = out;
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("hmcm: service install: {e}");
            EXIT_GENERIC
        }
    }
}

async fn service_uninstall(cli: &Cli) -> i32 {
    match crate::launchd_svc::uninstall() {
        Ok(()) => {
            if !cli.quiet {
                println!("uninstalled {}", crate::launchd_svc::LABEL);
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("hmcm: service uninstall: {e}");
            EXIT_GENERIC
        }
    }
}

async fn service_status(cli: &Cli) -> i32 {
    let data_root = cli.data_root.clone();
    let v = crate::launchd_svc::status(move || {
        let dr = data_root.clone();
        async move { IpcClient::new(socket_for(dr.as_ref())).status().await }
    })
    .await;
    print_value(cli, &v);
    if v["healthy"].as_bool().unwrap_or(false) {
        EXIT_OK
    } else {
        EXIT_GENERIC
    }
}

async fn run_scan(cli: &Cli, full: bool, roots: &[PathBuf], no_daemon: bool) -> i32 {
    if no_daemon {
        // OBSERVE-ONLY path — the only thing this branch can produce is
        // an ObserveOnlyReport (read-only enumeration, no plan/exec).
        let roots = if roots.is_empty() {
            vec![crate::paths::home_dir().join("Library").join("Caches")]
        } else {
            roots.to_vec()
        };
        let rep = observe_scan(&roots);
        let mut v = rep.to_json();
        v["full"] = json!(full);
        print_value(cli, &v);
        return EXIT_OK;
    }
    // Daemon path — goes through IPC scan_now (never mutates).
    let args = json!({
        "roots": roots.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
        "full": full,
    });
    match ipc_call(cli, "scan_now", args).await {
        Ok(v) => {
            print_value(cli, &v);
            EXIT_OK
        }
        Err(e) => err_exit(cli, &e),
    }
}

async fn run_status(cli: &Cli, watch: bool) -> i32 {
    if !watch {
        return match ipc_call(cli, "status", json!({})).await {
            Ok(v) => {
                print_value(cli, &v);
                EXIT_OK
            }
            Err(e) => err_exit(cli, &e),
        };
    }
    // --watch: poll every 2s until Ctrl-C.
    loop {
        match ipc_call(cli, "status", json!({})).await {
            Ok(v) => {
                if cli.json {
                    println!("{}", serde_json::to_string(&v).unwrap_or_default());
                } else {
                    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                }
            }
            Err(e) => eprintln!("hmcm: status: {}", e.message()),
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

async fn run_quarantine(cli: &Cli, cmd: &QuarantineCmd) -> i32 {
    let (ipc_cmd, args) = match cmd {
        QuarantineCmd::List => ("quarantine_list", json!({})),
        QuarantineCmd::Restore { id } => ("quarantine_restore", json!({"entry_id": id})),
        QuarantineCmd::Purge { id } => ("quarantine_purge_now", json!({"entry_id": id})),
        QuarantineCmd::Stats => {
            // GAP(ngc/e4h): no dedicated quarantine_stats cmd in S25.2 —
            // approximate via quarantine_list filtered client-side.
            ("quarantine_list", json!({"stats": true}))
        }
    };
    match ipc_call(cli, ipc_cmd, args).await {
        Ok(v) => {
            print_value(cli, &v);
            EXIT_OK
        }
        Err(e) => err_exit(cli, &e),
    }
}

async fn run_lease(cli: &Cli, cmd: &LeaseCmd) -> i32 {
    let cwd = std::env::current_dir().ok();
    let (ipc_cmd, args) = match cmd {
        LeaseCmd::Acquire {
            path,
            owner,
            session_id,
            ttl_secs,
        } => (
            "lease_acquire",
            json!({
                "path": path.clone().or(cwd.clone()).unwrap_or_default(),
                "owner": owner,
                "session_id": session_id,
                "ttl_secs": ttl_secs,
            }),
        ),
        LeaseCmd::Release { path, session_id } => (
            "lease_release",
            json!({
                "path": path.clone().or(cwd.clone()).unwrap_or_default(),
                "session_id": session_id,
            }),
        ),
        LeaseCmd::Heartbeat {
            path,
            session_id,
            ttl_secs,
        } => (
            "lease_heartbeat",
            json!({
                "path": path.clone().or(cwd.clone()).unwrap_or_default(),
                "session_id": session_id,
                "ttl_secs": ttl_secs,
            }),
        ),
        LeaseCmd::List => ("lease_list", json!({})),
    };
    match ipc_call(cli, ipc_cmd, args).await {
        Ok(v) => {
            print_value(cli, &v);
            EXIT_OK
        }
        Err(e) => err_exit(cli, &e),
    }
}

async fn run_advise(cli: &Cli, category: Option<&str>) -> i32 {
    // Surface recent notify ledger records + pending reviews via IPC.
    // GAP(baz.1): a dedicated notify_history read may be added to S25.2;
    // until then we tail the ledger for kind=notify records.
    let args = json!({"n": 20, "kinds": ["notify", "review_request"]});
    match ipc_call(cli, "ledger_tail", args).await {
        Ok(v) => {
            // client-side category filter when requested
            let out = if let Some(cat) = category {
                let filtered: Vec<Value> = v
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|r| {
                        r.get("category")
                            .and_then(Value::as_str)
                            .map(|c| c == cat)
                            .unwrap_or(true)
                    })
                    .collect();
                json!(filtered)
            } else {
                v
            };
            print_value(cli, &out);
            EXIT_OK
        }
        Err(e) => err_exit(cli, &e),
    }
}

fn run_config(cli: &Cli, cmd: &ConfigCmd) -> i32 {
    let path = cli.config.clone().unwrap_or_else(crate::paths::config_path);
    match cmd {
        ConfigCmd::Path => {
            println!("{}", path.display());
            EXIT_OK
        }
        ConfigCmd::Show => match std::fs::read_to_string(&path) {
            Ok(s) => {
                print!("{s}");
                EXIT_OK
            }
            Err(_) => {
                eprintln!("hmcm: no config at {} (defaults in effect)", path.display());
                EXIT_OK // absence is not an error — defaults apply
            }
        },
        ConfigCmd::Validate => {
            match std::fs::read_to_string(&path) {
                Ok(s) => match serde_yaml::from_str::<serde_yaml::Value>(&s) {
                    Ok(v) => {
                        if cli.json {
                            println!("{}", json!({"ok": true, "path": path}));
                        } else {
                            println!("config ok: {}", path.display());
                        }
                        let _ = v;
                        EXIT_OK
                    }
                    Err(e) => {
                        eprintln!("hmcm: invalid config: {e}");
                        EXIT_POLICY
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // No config = defaults = valid.
                    println!("no config file; defaults valid");
                    EXIT_OK
                }
                Err(e) => {
                    eprintln!("hmcm: cannot read config: {e}");
                    EXIT_GENERIC
                }
            }
        }
    }
}

async fn run_policy(cli: &Cli, cmd: &PolicyCmd) -> i32 {
    match cmd {
        PolicyCmd::Get => match ipc_call(cli, "policy_get", json!({})).await {
            Ok(v) => {
                print_value(cli, &v);
                EXIT_OK
            }
            Err(e) => err_exit(cli, &e),
        },
        PolicyCmd::Mode { mode } => {
            // Valid modes per jv7 spec.
            const MODES: &[&str] = &["observe", "canary", "enforce", "fallback_safe"];
            if !MODES.contains(&mode.as_str()) {
                eprintln!(
                    "hmcm: invalid mode '{mode}' (expected one of: {})",
                    MODES.join(", ")
                );
                return EXIT_USAGE;
            }
            match ipc_call(cli, "policy_set_mode", json!({"mode": mode})).await {
                Ok(v) => {
                    print_value(cli, &v);
                    EXIT_OK
                }
                Err(e) => {
                    // policy-invalid from daemon → exit 4
                    if e.code() == Some("HMCMM-4003") {
                        eprintln!("hmcm: {}", e.message());
                        EXIT_POLICY
                    } else {
                        err_exit(cli, &e)
                    }
                }
            }
        }
    }
}

async fn run_ledger(cli: &Cli, cmd: &LedgerCmd) -> i32 {
    let (ipc_cmd, args) = match cmd {
        LedgerCmd::Tail { n } => ("ledger_tail", json!({"n": n})),
        LedgerCmd::Stats => ("ledger_stats", json!({})),
        LedgerCmd::Soak { days } => ("soak_report", json!({"days": days})),
        LedgerCmd::Phase2 => ("phase2_report", json!({})),
        LedgerCmd::Replay { from, to } => ("replay", json!({"from": from, "to": to})),
    };
    match ipc_call(cli, ipc_cmd, args).await {
        Ok(v) => {
            print_value(cli, &v);
            EXIT_OK
        }
        Err(e) => err_exit(cli, &e),
    }
}

/// Minimal completion scripts — static, no runtime deps.
fn completion_script(shell: &str) -> String {
    let cmds = "daemon service scan status plan approve reject verify \
                quarantine lease agent review advise doctor config policy \
                explain ledger hook completion";
    match shell {
        "bash" => format!(
            "_hmcm() {{ COMPREPLY=($(compgen -W \"{cmds}\" -- \"$2\")); }}\n\
             complete -F _hmcm hmcm\n"
        ),
        "zsh" => format!(
            "#compdef hmcm\n_hmcm() {{ local -a cmds; cmds=({cmds}); _describe 'command' cmds }}\n"
        ),
        "fish" => {
            let mut s = String::new();
            for c in cmds.split_whitespace() {
                s.push_str(&format!(
                    "complete -c hmcm -f -n '__fish_use_subcommand' -a {c}\n"
                ));
            }
            s
        }
        other => format!("# no completion template for '{other}'\n# commands: {cmds}\n"),
    }
}

// Silence unused-import warning path if Value ends up unneeded in some
// cfg — it IS used above; keep the import.
#[allow(dead_code)]
fn _unused(_: Value) {}
